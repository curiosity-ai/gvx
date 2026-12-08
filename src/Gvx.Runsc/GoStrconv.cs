// Go strconv helpers that runsc and pkg/gvx output depends on: Quote (fmt %q)
// and ParseInt with its error text. Ports parts of strconv/quote.go and
// strconv/atoi.go.

using System.Globalization;
using System.Text;

namespace Gvx.Runsc;

/// <summary>A strconv.NumError: Err is ErrSyntax or ErrRange.</summary>
internal sealed class GoNumError(string func, string num, bool range)
    : FormatException($"strconv.{func}: parsing {GoStrconv.Quote(num)}: {(range ? "value out of range" : "invalid syntax")}")
{
    /// <summary>True for strconv.ErrRange, false for strconv.ErrSyntax.</summary>
    public bool IsRange { get; } = range;
}

internal static class GoStrconv
{
    /// <summary>Go strconv.Quote of the UTF-8 encoding of s.</summary>
    public static string Quote(string s) => Quote(Encoding.UTF8.GetBytes(s));

    /// <summary>Go strconv.Quote of bytes; invalid UTF-8 bytes become \x escapes.</summary>
    public static string Quote(ReadOnlySpan<byte> s)
    {
        var sb = new StringBuilder(s.Length + 2).Append('"');
        int i = 0;
        while (i < s.Length)
        {
            if (Rune.DecodeFromUtf8(s[i..], out Rune r, out int n) != System.Buffers.OperationStatus.Done)
            {
                sb.Append("\\x").Append(s[i].ToString("x2", CultureInfo.InvariantCulture));
                i++;
                continue;
            }
            i += n;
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
                if (c is >= 0x20 and < 0x7f)
                {
                    sb.Append((char)c);
                }
                else
                {
                    sb.Append("\\x").Append(c.ToString("x2", CultureInfo.InvariantCulture));
                }
            }
            else if (IsPrint(r))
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

    // Go unicode.IsPrint: letters, marks, numbers, punctuation, symbols, and
    // the ASCII space. Other spaces such as U+00A0 are not printable.
    private static bool IsPrint(Rune r) => Rune.GetUnicodeCategory(r) switch
    {
        UnicodeCategory.UppercaseLetter or UnicodeCategory.LowercaseLetter or UnicodeCategory.TitlecaseLetter or
        UnicodeCategory.ModifierLetter or UnicodeCategory.OtherLetter or UnicodeCategory.NonSpacingMark or
        UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark or UnicodeCategory.DecimalDigitNumber or
        UnicodeCategory.LetterNumber or UnicodeCategory.OtherNumber or UnicodeCategory.ConnectorPunctuation or
        UnicodeCategory.DashPunctuation or UnicodeCategory.OpenPunctuation or UnicodeCategory.ClosePunctuation or
        UnicodeCategory.InitialQuotePunctuation or UnicodeCategory.FinalQuotePunctuation or
        UnicodeCategory.OtherPunctuation or UnicodeCategory.MathSymbol or UnicodeCategory.CurrencySymbol or
        UnicodeCategory.ModifierSymbol or UnicodeCategory.OtherSymbol => true,
        _ => false,
    };

    private static char Lower(char c) => (char)(c | 0x20);

    /// <summary>Go strconv.ParseInt with bitSize 64 and base 0 or 10. Throws GoNumError.</summary>
    public static long ParseInt(string s, int @base)
    {
        if (s.Length == 0)
        {
            throw new GoNumError("ParseInt", s, false);
        }
        string s0 = s;
        bool neg = false;
        if (s[0] == '+')
        {
            s = s[1..];
        }
        else if (s[0] == '-')
        {
            neg = true;
            s = s[1..];
        }
        ulong un;
        try
        {
            un = ParseUint(s, @base);
        }
        catch (GoNumError e) when (!e.IsRange)
        {
            throw new GoNumError("ParseInt", s0, false);
        }
        catch (GoNumError)
        {
            un = ulong.MaxValue;
        }
        const ulong cutoff = 1UL << 63;
        if (!neg && un >= cutoff)
        {
            throw new GoNumError("ParseInt", s0, true);
        }
        if (neg && un > cutoff)
        {
            throw new GoNumError("ParseInt", s0, true);
        }
        long n = (long)un;
        return neg ? -n : n;
    }

    /// <summary>Go strconv.ParseUint with bitSize 64 and base 0 or 10. Throws GoNumError.</summary>
    public static ulong ParseUint(string s, int @base)
    {
        if (s.Length == 0)
        {
            throw new GoNumError("ParseUint", s, false);
        }
        bool base0 = @base == 0;
        string s0 = s;
        if (base0)
        {
            @base = 10;
            if (s[0] == '0')
            {
                if (s.Length >= 3 && Lower(s[1]) == 'b')
                {
                    @base = 2;
                    s = s[2..];
                }
                else if (s.Length >= 3 && Lower(s[1]) == 'o')
                {
                    @base = 8;
                    s = s[2..];
                }
                else if (s.Length >= 3 && Lower(s[1]) == 'x')
                {
                    @base = 16;
                    s = s[2..];
                }
                else
                {
                    @base = 8;
                    s = s[1..];
                }
            }
        }
        ulong cutoff = ulong.MaxValue / (ulong)@base + 1;
        bool underscores = false;
        ulong n = 0;
        foreach (char c in Encoding.UTF8.GetBytes(s).Select(b => (char)b))
        {
            int d;
            if (c == '_' && base0)
            {
                underscores = true;
                continue;
            }
            else if (c is >= '0' and <= '9')
            {
                d = c - '0';
            }
            else if (Lower(c) is >= 'a' and <= 'z')
            {
                d = Lower(c) - 'a' + 10;
            }
            else
            {
                throw new GoNumError("ParseUint", s0, false);
            }
            if (d >= @base)
            {
                throw new GoNumError("ParseUint", s0, false);
            }
            if (n >= cutoff)
            {
                throw new GoNumError("ParseUint", s0, true);
            }
            n *= (ulong)@base;
            ulong n1 = n + (ulong)d;
            if (n1 < n)
            {
                throw new GoNumError("ParseUint", s0, true);
            }
            n = n1;
        }
        if (underscores && !UnderscoreOK(s0))
        {
            throw new GoNumError("ParseUint", s0, false);
        }
        return n;
    }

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
            if (s[i] is >= '0' and <= '9' || (hex && Lower(s[i]) is >= 'a' and <= 'f'))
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
}
