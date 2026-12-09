// Port of resource.Quantity's JSON form from k8s.io/apimachinery
// pkg/api/resource (quantity.go, amount.go, math.go, suffix.go) with the
// parts of gopkg.in/inf.v0 it reaches. ParseQuantity keeps Go's split
// between the int64 fast path, which may cache the input string as the
// canonical form, and the inf.Dec path; both hold exact values here as an
// unscaled BigInteger and a base-10 exponent, which gives the same
// canonical text as Go's int64 and big.Int arithmetic.

using System.Globalization;
using System.Numerics;
using System.Text;

namespace Gvx.Webhook;

/// <summary>resource.Quantity: an exact decimal, a format, and the cached string.</summary>
internal sealed class Quantity
{
    private const string DecimalExponent = "DecimalExponent";
    private const string BinarySI = "BinarySI";
    private const string DecimalSI = "DecimalSI";

    // The value is Unscaled * 10^Exp.
    private BigInteger _unscaled;
    private int _exp;

    /// <summary>Go: q.s, the cached canonical string.</summary>
    public string S { get; private set; } = "";

    /// <summary>Go: q.Format.</summary>
    public string Format { get; private set; } = "";

    /// <summary>Go: Quantity.UnmarshalJSON. Returns false on a parse error.</summary>
    public bool UnmarshalJson(ReadOnlySpan<byte> value)
    {
        if (value.SequenceEqual("null"u8))
        {
            // Go clears the amount but keeps the cached string and format.
            _unscaled = BigInteger.Zero;
            _exp = 0;
            return true;
        }
        int l = value.Length;
        if (l >= 2 && value[0] == '"' && value[l - 1] == '"')
        {
            value = value[1..^1];
        }
        // Go converts the raw bytes to a string; every byte matters, so map
        // them one to one.
        if (!TryParse(GoTrimSpace(Latin1(value)), out Quantity? parsed))
        {
            return false;
        }
        _unscaled = parsed._unscaled;
        _exp = parsed._exp;
        S = parsed.S;
        Format = parsed.Format;
        return true;
    }

    private static string Latin1(ReadOnlySpan<byte> b)
    {
        var sb = new StringBuilder(b.Length);
        foreach (byte c in b)
        {
            sb.Append((char)c);
        }
        return sb.ToString();
    }

    // strings.TrimSpace on bytes held one per char: ASCII space and the
    // UTF-8 forms of the Unicode spaces.
    private static string GoTrimSpace(string s)
    {
        byte[] b = new byte[s.Length];
        for (int i = 0; i < s.Length; i++)
        {
            b[i] = (byte)s[i];
        }
        string utf = Encoding.UTF8.GetString(b);
        if (!System.Text.Unicode.Utf8.IsValid(b))
        {
            // Trim only ASCII space around invalid text; it cannot parse anyway.
            return s.Trim(' ', '\t', '\n', '\v', '\f', '\r');
        }
        return Latin1(Encoding.UTF8.GetBytes(GoText.TrimSpace(utf)));
    }

    /// <summary>Go: ParseQuantity. The input holds one byte per char.</summary>
    public static bool TryParse(string str, out Quantity q)
    {
        q = new Quantity();
        if (str.Length == 0)
        {
            return false;
        }
        if (str == "0")
        {
            q.Format = DecimalSI;
            q.S = str;
            return true;
        }
        if (!ParseQuantityString(str, out bool positive, out string value, out string num, out string denom, out string suf))
        {
            return false;
        }
        if (!Interpret(suf, out int b, out int exponent, out string format))
        {
            return false;
        }
        int precision = 0;
        int scale = 0;
        long mantissa = 1;
        switch (format)
        {
            case DecimalExponent:
            case DecimalSI:
                scale = exponent;
                precision = 18 - (num.Length + denom.Length);
                break;
            case BinarySI:
                scale = 0;
                if (exponent >= 0 && denom.Length == 0)
                {
                    mantissa <<= exponent;
                    precision = 15 - num.Length - (int)((float)exponent * 3 / 10) - 1;
                }
                else
                {
                    precision = -1;
                }
                break;
        }

        if (precision >= 0)
        {
            scale = unchecked(scale - denom.Length);
            if (scale >= -9)
            {
                string shifted = num + denom;
                if (!long.TryParse(shifted, NumberStyles.None, CultureInfo.InvariantCulture, out long v))
                {
                    return false;
                }
                if (Int64Multiply(v, mantissa, out long result))
                {
                    if (!positive)
                    {
                        result = -result;
                    }
                    q._unscaled = result;
                    q._exp = scale;
                    q.Format = format;
                    // Reuse the input when it is already canonical.
                    if (format == BinarySI)
                    {
                        if (exponent % 10 == 0 && (v & 0x07) != 0)
                        {
                            q.S = str;
                        }
                    }
                    else if (scale % 3 == 0 && !shifted.EndsWith("000", StringComparison.Ordinal) && shifted[0] != '0')
                    {
                        q.S = str;
                    }
                    return true;
                }
            }
        }

        // inf.Dec.SetString(value): a sign, digits, at most one point.
        if (!DecSetString(value, out BigInteger unscaled, out int decScale))
        {
            return false;
        }
        if (b == 10)
        {
            decScale = unchecked(decScale - exponent);
        }
        else if (b == 2)
        {
            unscaled *= BigInteger.One << exponent;
        }
        int sign = unscaled.Sign;
        if (sign == -1)
        {
            unscaled = -unscaled;
        }
        // Round non-zero values up to the nearest nano.
        if (!unscaled.IsZero)
        {
            RoundUp(ref unscaled, ref decScale, 9);
        }
        if (format == BinarySI && CompareDec(unscaled, decScale, long.MaxValue, 0) > 0)
        {
            unscaled = long.MaxValue;
            decScale = 0;
        }
        if (format == BinarySI && CompareDec(unscaled, decScale, 1, 0) < 0 && !unscaled.IsZero)
        {
            format = DecimalSI;
        }
        if (sign == -1)
        {
            unscaled = -unscaled;
        }
        q._unscaled = unscaled;
        q._exp = -decScale;
        q.Format = format;
        return true;
    }

    // Go: int64Multiply.
    private static bool Int64Multiply(long a, long b, out long c)
    {
        if (a == 0 || b == 0 || a == 1 || b == 1)
        {
            c = unchecked(a * b);
            return true;
        }
        if (a == long.MinValue || b == long.MinValue)
        {
            c = 0;
            return false;
        }
        c = unchecked(a * b);
        return c / b == a;
    }

    // inf.Dec.scan for the strings parseQuantityString produces.
    private static bool DecSetString(string s, out BigInteger unscaled, out int scale)
    {
        unscaled = BigInteger.Zero;
        scale = 0;
        var digits = new StringBuilder();
        int dp = -1;
        bool neg = false;
        bool any = false;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c is '+' or '-')
            {
                if (i != 0)
                {
                    return false;
                }
                neg = c == '-';
            }
            else if (c == '.')
            {
                if (dp >= 0)
                {
                    return false;
                }
                dp = digits.Length;
            }
            else if (c is >= '0' and <= '9')
            {
                digits.Append(c);
                any = true;
            }
            else
            {
                return false;
            }
        }
        if (!any)
        {
            return false;
        }
        unscaled = BigInteger.Parse(digits.ToString(), NumberStyles.None, CultureInfo.InvariantCulture);
        if (neg)
        {
            unscaled = -unscaled;
        }
        scale = dp >= 0 ? digits.Length - dp : 0;
        return true;
    }

    // inf.Dec.Round(x, s, RoundUp) for a non-negative x: away from zero.
    private static void RoundUp(ref BigInteger unscaled, ref int scale, int to)
    {
        if (scale <= to)
        {
            unscaled *= BigInteger.Pow(10, to - scale);
            scale = to;
            return;
        }
        int drop = scale - to;
        BigInteger q;
        BigInteger rem;
        if (drop > unscaled.GetByteCount() * 3 + 2)
        {
            // Every digit goes: a positive value rounds up to one unit.
            q = BigInteger.Zero;
            rem = unscaled;
        }
        else
        {
            q = BigInteger.DivRem(unscaled, BigInteger.Pow(10, drop), out rem);
        }
        if (!rem.IsZero)
        {
            q += unscaled.Sign;
        }
        unscaled = q;
        scale = to;
    }

    // Compares a*10^-as with b*10^-bs.
    private static int CompareDec(BigInteger a, int aScale, BigInteger b, int bScale)
    {
        if (aScale > bScale)
        {
            b *= BigInteger.Pow(10, aScale - bScale);
        }
        else if (bScale > aScale)
        {
            a *= BigInteger.Pow(10, bScale - aScale);
        }
        return a.CompareTo(b);
    }

    // Compares the value with y.
    private int CmpInt64(long y)
    {
        BigInteger a = _unscaled;
        BigInteger b = y;
        if (_exp > 0)
        {
            a *= BigInteger.Pow(10, _exp);
        }
        else if (_exp < 0)
        {
            b *= BigInteger.Pow(10, -_exp);
        }
        return a.CompareTo(b);
    }

    // Go: parseQuantityString.
    private static bool ParseQuantityString(string str, out bool positive, out string value, out string num, out string denom, out string suffix)
    {
        positive = true;
        value = num = denom = suffix = "";
        int pos = 0;
        int end = str.Length;
        if (pos < end)
        {
            switch (str[0])
            {
                case '-':
                    positive = false;
                    pos++;
                    break;
                case '+':
                    pos++;
                    break;
            }
        }
        // Leading zeros.
        for (int i = pos; ; i++)
        {
            if (i >= end)
            {
                num = "0";
                value = num;
                return true;
            }
            if (str[i] == '0')
            {
                pos++;
            }
            else
            {
                break;
            }
        }
        // The numerator.
        for (int i = pos; ; i++)
        {
            if (i >= end)
            {
                num = str[pos..end];
                value = str[..end];
                return true;
            }
            if (str[i] is < '0' or > '9')
            {
                num = str[pos..i];
                pos = i;
                break;
            }
        }
        if (num.Length == 0)
        {
            num = "0";
        }
        // The denominator.
        if (pos < end && str[pos] == '.')
        {
            pos++;
            for (int i = pos; ; i++)
            {
                if (i >= end)
                {
                    denom = str[pos..end];
                    value = str[..end];
                    return true;
                }
                if (str[i] is < '0' or > '9')
                {
                    denom = str[pos..i];
                    pos = i;
                    break;
                }
            }
        }
        value = str[..pos];
        // The suffix.
        int suffixStart = pos;
        for (int i = pos; ; i++)
        {
            if (i >= end)
            {
                suffix = str[suffixStart..end];
                return true;
            }
            if (!"eEinumkKMGTP".Contains(str[i], StringComparison.Ordinal))
            {
                pos = i;
                break;
            }
        }
        if (pos < end && str[pos] is '-' or '+')
        {
            pos++;
        }
        for (int i = pos; ; i++)
        {
            if (i >= end)
            {
                suffix = str[suffixStart..end];
                return true;
            }
            if (str[i] is < '0' or > '9')
            {
                break;
            }
        }
        return false;
    }

    // Go: quantitySuffixer.interpret.
    private static bool Interpret(string s, out int b, out int exponent, out string format)
    {
        b = 10;
        format = DecimalSI;
        exponent = s switch
        {
            "" => 0,
            "n" => -9,
            "u" => -6,
            "m" => -3,
            "k" => 3,
            "M" => 6,
            "G" => 9,
            "T" => 12,
            "P" => 15,
            "E" => 18,
            _ => int.MinValue,
        };
        if (exponent != int.MinValue)
        {
            return true;
        }
        format = BinarySI;
        b = 2;
        exponent = s switch
        {
            "Ki" => 10,
            "Mi" => 20,
            "Gi" => 30,
            "Ti" => 40,
            "Pi" => 50,
            "Ei" => 60,
            _ => int.MinValue,
        };
        if (exponent != int.MinValue)
        {
            return true;
        }
        format = DecimalExponent;
        b = 10;
        if (s.Length > 1 && (s[0] == 'E' || s[0] == 'e'))
        {
            if (!GoText.TryParseInt(Encoding.Latin1.GetBytes(s[1..]), 10, out long parsed))
            {
                exponent = 0;
                return false;
            }
            exponent = unchecked((int)parsed);
            return true;
        }
        exponent = 0;
        return false;
    }

    /// <summary>Go: Quantity.MarshalJSON, with the quotes.</summary>
    public string MarshalJson() => "\"" + (S.Length > 0 ? S : Canonicalize()) + "\"";

    // Go: CanonicalizeBytes, number and suffix joined.
    private string Canonicalize()
    {
        if (_unscaled.IsZero)
        {
            return "0";
        }
        string format = Format;
        switch (format)
        {
            case DecimalExponent:
            case DecimalSI:
                break;
            case BinarySI:
                if (CmpInt64(-1024) > 0 && CmpInt64(1024) < 0)
                {
                    format = DecimalSI;
                }
                else if (_exp < 0)
                {
                    // AsScale(0) rounds a fraction up; inexact keeps DecimalSI.
                    BigInteger u = _unscaled;
                    int s = -_exp;
                    BigInteger orig = u;
                    RoundUpSigned(ref u, ref s);
                    if (CompareDec(u, 0, orig, -_exp) != 0)
                    {
                        format = DecimalSI;
                    }
                }
                break;
            default:
                format = DecimalExponent;
                break;
        }
        if (format == BinarySI)
        {
            BigInteger v = _exp >= 0 ? _unscaled * BigInteger.Pow(10, _exp) : _unscaled / BigInteger.Pow(10, -_exp);
            int e2 = 0;
            while (!v.IsZero && (v % 1024).IsZero)
            {
                v /= 1024;
                e2++;
            }
            return v.ToString(CultureInfo.InvariantCulture) + (e2 switch
            {
                1 => "Ki",
                2 => "Mi",
                3 => "Gi",
                4 => "Ti",
                5 => "Pi",
                6 => "Ei",
                _ => "",
            });
        }
        BigInteger m = _unscaled;
        int exponent = _exp;
        while (!m.IsZero && (m % 10).IsZero)
        {
            m /= 10;
            exponent++;
        }
        while (exponent % 3 != 0)
        {
            m *= 10;
            exponent--;
        }
        string number = m.ToString(CultureInfo.InvariantCulture);
        if (format == DecimalExponent)
        {
            return exponent == 0 ? number : number + "e" + exponent.ToString(CultureInfo.InvariantCulture);
        }
        return number + (exponent switch
        {
            -9 => "n",
            -6 => "u",
            -3 => "m",
            3 => "k",
            6 => "M",
            9 => "G",
            12 => "T",
            15 => "P",
            18 => "E",
            _ => "",
        });
    }

    // Rounds a signed decimal to scale 0 away from zero.
    private static void RoundUpSigned(ref BigInteger unscaled, ref int scale)
    {
        int sign = unscaled.Sign;
        BigInteger abs = BigInteger.Abs(unscaled);
        RoundUp(ref abs, ref scale, 0);
        unscaled = sign < 0 ? -abs : abs;
    }
}
