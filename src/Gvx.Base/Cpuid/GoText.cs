// Go formatting and parsing helpers that pkg/cpuid relies on: fmt %q
// (strconv.Quote), fmt %.Nf, strconv.ParseUint with base 0, and
// strconv.ParseFloat. Ports the relevant parts of Go's strconv/quote.go,
// strconv/atoi.go, and strconv/atof.go.

using System.Globalization;
using System.Text;

namespace Gvx.Cpuid;

internal static class GoText
{
    /// <summary>
    /// Go <c>strconv.Quote</c> of the UTF-8 encoding of s. Non-ASCII runes
    /// count as printable when their Unicode category is a letter, mark,
    /// number, punctuation, or symbol, as in Go's unicode.IsPrint.
    /// </summary>
    internal static string Quote(string s)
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

    /// <summary>Go <c>fmt</c> verb <c>%.{prec}f</c> of a float64.</summary>
    internal static string FormatFixed(double v, int prec)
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
    internal static bool TryParseUint(string s, out ulong v, out string? err)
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
    internal static bool TryParseFloat(string s, out double v, out string? err)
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
