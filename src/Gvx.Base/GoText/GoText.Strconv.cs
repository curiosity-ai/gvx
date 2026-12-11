// strconv number parsing (strconv/atoi.go, strconv/atof.go) with Go's
// error text.

using System.Globalization;
using System.Text;

namespace Gvx;

/// <summary>
/// A strconv.NumError (Go: *strconv.NumError). The message is Go's text; IsRange
/// tells strconv.ErrRange from strconv.ErrSyntax.
/// </summary>
public sealed class GoNumError : FormatException
{
    internal GoNumError(string func, ReadOnlySpan<byte> num, bool range)
        : base($"strconv.{func}: parsing {GoText.Quote(num)}: {(range ? "value out of range" : "invalid syntax")}")
    {
        Func = func;
        Num = Encoding.UTF8.GetString(num);
        IsRange = range;
    }

    /// <summary>The strconv function name, such as ParseInt.</summary>
    public string Func { get; }

    /// <summary>The input, decoded as UTF-8.</summary>
    public string Num { get; }

    /// <summary>True for strconv.ErrRange, false for strconv.ErrSyntax.</summary>
    public bool IsRange { get; }
}

public static partial class GoText
{
    private enum NumErr : byte
    {
        None,
        Syntax,
        Range,
    }

    private static byte LowerB(byte c) => (byte)(c | 0x20);

    // strconv.ParseUint(s, base, bitSize). Base 0 reads a 0b, 0o, 0x, or 0
    // prefix and allows underscores. On a range error v is the largest
    // bitSize-bit value; on a syntax error it is 0.
    private static NumErr ParseUintCore(ReadOnlySpan<byte> s, int @base, int bitSize, out ulong v)
    {
        v = 0;
        if (s.IsEmpty)
        {
            return NumErr.Syntax;
        }
        bool base0 = @base == 0;
        ReadOnlySpan<byte> s0 = s;
        if (@base is >= 2 and <= 36)
        {
            // Valid base; nothing to do.
        }
        else if (base0)
        {
            @base = 10;
            if (s[0] == '0')
            {
                if (s.Length >= 3 && LowerB(s[1]) == 'b')
                {
                    @base = 2;
                    s = s[2..];
                }
                else if (s.Length >= 3 && LowerB(s[1]) == 'o')
                {
                    @base = 8;
                    s = s[2..];
                }
                else if (s.Length >= 3 && LowerB(s[1]) == 'x')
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
        else
        {
            throw new ArgumentOutOfRangeException(nameof(@base), "invalid base " + @base.ToString(CultureInfo.InvariantCulture));
        }
        if (bitSize == 0)
        {
            bitSize = 64;
        }
        else if (bitSize is < 0 or > 64)
        {
            throw new ArgumentOutOfRangeException(nameof(bitSize), "invalid bit size " + bitSize.ToString(CultureInfo.InvariantCulture));
        }
        ulong cutoff = (ulong.MaxValue / (ulong)@base) + 1;
        ulong maxVal = bitSize == 64 ? ulong.MaxValue : (1UL << bitSize) - 1;
        bool underscores = false;
        ulong n = 0;
        foreach (byte c in s)
        {
            int d;
            if (c == '_' && base0)
            {
                underscores = true;
                continue;
            }
            else if (c is >= (byte)'0' and <= (byte)'9')
            {
                d = c - '0';
            }
            else if (LowerB(c) is >= (byte)'a' and <= (byte)'z')
            {
                d = LowerB(c) - 'a' + 10;
            }
            else
            {
                return NumErr.Syntax;
            }
            if (d >= @base)
            {
                return NumErr.Syntax;
            }
            if (n >= cutoff)
            {
                // n*base overflows.
                v = maxVal;
                return NumErr.Range;
            }
            n *= (ulong)@base;
            ulong n1 = n + (ulong)d;
            if (n1 < n || n1 > maxVal)
            {
                v = maxVal;
                return NumErr.Range;
            }
            n = n1;
        }
        if (underscores && !UnderscoreOK(s0))
        {
            return NumErr.Syntax;
        }
        v = n;
        return NumErr.None;
    }

    // strconv.ParseInt(s, base, bitSize). On a range error v is the clamped value.
    private static NumErr ParseIntCore(ReadOnlySpan<byte> s, int @base, int bitSize, out long v)
    {
        v = 0;
        if (s.IsEmpty)
        {
            return NumErr.Syntax;
        }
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
        NumErr e = ParseUintCore(s, @base, bitSize, out ulong un);
        if (e == NumErr.Syntax)
        {
            return e;
        }
        if (e == NumErr.Range)
        {
            un = ulong.MaxValue;
        }
        if (bitSize == 0)
        {
            bitSize = 64;
        }
        ulong cutoff = 1UL << (bitSize - 1);
        if (!neg && un >= cutoff)
        {
            v = (long)(cutoff - 1);
            return NumErr.Range;
        }
        if (neg && un > cutoff)
        {
            v = -(long)cutoff;
            return NumErr.Range;
        }
        v = neg ? -(long)un : (long)un;
        return NumErr.None;
    }

    private static string? NumErrText(NumErr e, string fn, ReadOnlySpan<byte> s) => e switch
    {
        NumErr.None => null,
        NumErr.Syntax => $"strconv.{fn}: parsing {Quote(s)}: invalid syntax",
        _ => $"strconv.{fn}: parsing {Quote(s)}: value out of range",
    };

    /// <summary>
    /// strconv.ParseUint(s, base, bitSize) over bytes, without allocation.
    /// Returns false on error; v then holds Go's value (0, or the largest
    /// value for a range error).
    /// </summary>
    public static bool TryParseUint(ReadOnlySpan<byte> s, int @base, out ulong v, int bitSize = 64) =>
        ParseUintCore(s, @base, bitSize, out v) == NumErr.None;

    /// <summary>Like TryParseUint, and sets err to Go's error text on failure.</summary>
    public static bool TryParseUint(ReadOnlySpan<byte> s, int @base, int bitSize, out ulong v, out string? err)
    {
        NumErr e = ParseUintCore(s, @base, bitSize, out v);
        err = NumErrText(e, "ParseUint", s);
        return e == NumErr.None;
    }

    /// <summary>strconv.ParseUint(s, base, bitSize) of the UTF-8 encoding of s, with Go's error text.</summary>
    public static bool TryParseUint(string s, int @base, int bitSize, out ulong v, out string? err) =>
        TryParseUint(Encoding.UTF8.GetBytes(s), @base, bitSize, out v, out err);

    /// <summary>
    /// Go <c>strconv.ParseUint(s, 0, 64)</c>. On failure returns false and the
    /// Go error text; v then holds the value Go returns with the error.
    /// </summary>
    public static bool TryParseUint(string s, out ulong v, out string? err) => TryParseUint(s, 0, 64, out v, out err);

    /// <summary>strconv.ParseInt(s, base, bitSize) over bytes, without allocation. Returns false on error.</summary>
    public static bool TryParseInt(ReadOnlySpan<byte> s, int @base, out long v, int bitSize = 64) =>
        ParseIntCore(s, @base, bitSize, out v) == NumErr.None;

    /// <summary>Like TryParseInt, and sets err to Go's error text on failure.</summary>
    public static bool TryParseInt(ReadOnlySpan<byte> s, int @base, int bitSize, out long v, out string? err)
    {
        NumErr e = ParseIntCore(s, @base, bitSize, out v);
        err = NumErrText(e, "ParseInt", s);
        return e == NumErr.None;
    }

    /// <summary>strconv.ParseBool, with Go's error text on failure.</summary>
    public static bool TryParseBool(string s, out bool v, out string? err)
    {
        bool? r = s switch
        {
            "1" or "t" or "T" or "TRUE" or "true" or "True" => true,
            "0" or "f" or "F" or "FALSE" or "false" or "False" => false,
            _ => null,
        };
        v = r ?? false;
        err = r is null ? $"strconv.ParseBool: parsing {Quote(s)}: invalid syntax" : null;
        return r is not null;
    }

    /// <summary>strconv.Atoi on a 64-bit host: ParseInt(s, 10, 0) reporting "Atoi" in its error text.</summary>
    public static bool TryAtoi(string s, out long v, out string? err)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        NumErr e = ParseIntCore(b, 10, 64, out v);
        err = NumErrText(e, "Atoi", b);
        return e == NumErr.None;
    }

    /// <summary>strconv.ParseUint(s, base, bitSize). Throws <see cref="GoNumError"/>.</summary>
    public static ulong ParseUint(ReadOnlySpan<byte> s, int @base, int bitSize = 64)
    {
        NumErr e = ParseUintCore(s, @base, bitSize, out ulong v);
        return e == NumErr.None ? v : throw new GoNumError("ParseUint", s, e == NumErr.Range);
    }

    /// <summary>strconv.ParseUint(s, base, bitSize) of the UTF-8 encoding of s. Throws <see cref="GoNumError"/>.</summary>
    public static ulong ParseUint(string s, int @base, int bitSize = 64) => ParseUint(Encoding.UTF8.GetBytes(s), @base, bitSize);

    /// <summary>strconv.ParseInt(s, base, bitSize). Throws <see cref="GoNumError"/>.</summary>
    public static long ParseInt(ReadOnlySpan<byte> s, int @base, int bitSize = 64)
    {
        NumErr e = ParseIntCore(s, @base, bitSize, out long v);
        return e == NumErr.None ? v : throw new GoNumError("ParseInt", s, e == NumErr.Range);
    }

    /// <summary>strconv.ParseInt(s, base, bitSize) of the UTF-8 encoding of s. Throws <see cref="GoNumError"/>.</summary>
    public static long ParseInt(string s, int @base, int bitSize = 64) => ParseInt(Encoding.UTF8.GetBytes(s), @base, bitSize);

    // strconv.underscoreOK: underscores only between digits or after a base prefix.
    private static bool UnderscoreOK(ReadOnlySpan<byte> s)
    {
        byte saw = (byte)'^';
        int i = 0;
        if (s.Length >= 1 && (s[0] == '-' || s[0] == '+'))
        {
            s = s[1..];
        }
        bool hex = false;
        if (s.Length >= 2 && s[0] == '0' && (LowerB(s[1]) == 'b' || LowerB(s[1]) == 'o' || LowerB(s[1]) == 'x'))
        {
            i = 2;
            saw = (byte)'0';
            hex = LowerB(s[1]) == 'x';
        }
        for (; i < s.Length; i++)
        {
            if ((s[i] >= '0' && s[i] <= '9') || (hex && LowerB(s[i]) >= 'a' && LowerB(s[i]) <= 'f'))
            {
                saw = (byte)'0';
                continue;
            }
            if (s[i] == '_')
            {
                if (saw != '0')
                {
                    return false;
                }
                saw = (byte)'_';
                continue;
            }
            if (saw == '_')
            {
                return false;
            }
            saw = (byte)'!';
        }
        return saw != '_';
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
        if (underscores && !UnderscoreOK(Encoding.UTF8.GetBytes(s[..i])))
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
