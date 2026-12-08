// Go float formatting: strconv.FormatFloat with the shortest digits
// (strconv/ftoa.go, 'e', 'f', and 'g'), fmt's %v (the same as 'g'), %v of a
// complex number, and %.Nf.

using System.Globalization;
using System.Numerics;
using System.Text;

namespace Gvx;

public static partial class GoText
{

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
    /// Go: strconv.FormatFloat(v, fmt, -1, bitSize) for fmt 'e', 'f', or 'g'.
    /// NaN and infinities print as Go does ("NaN", "+Inf", "-Inf").
    /// </summary>
    public static string FormatFloat(double v, char fmt, int bitSize)
    {
        if (double.IsNaN(v))
        {
            return "NaN";
        }
        if (double.IsInfinity(v))
        {
            return v > 0 ? "+Inf" : "-Inf";
        }
        bool neg = double.IsNegative(v);
        FloatDigits(Math.Abs(v), bitSize, out string digs, out int dp);
        var sb = new StringBuilder(24);
        if (neg)
        {
            sb.Append('-');
        }
        int nd = digs.Length;
        switch (fmt)
        {
            case 'e':
                AppendE(sb, digs, dp, Math.Max(nd - 1, 0));
                break;
            case 'f':
                AppendF(sb, digs, dp, Math.Max(nd - dp, 0));
                break;
            default:
                // With the shortest precision Go switches to %e when the
                // exponent is below -4 or at least 6.
                int exp = dp - 1;
                if (exp < -4 || exp >= 6)
                {
                    AppendE(sb, digs, dp, nd - 1);
                }
                else
                {
                    AppendF(sb, digs, dp, Math.Max(nd - dp, 0));
                }
                break;
        }
        return sb.ToString();
    }

    /// <summary>
    /// Shortest decimal digits of a non-negative finite value, with the
    /// decimal point after dp digits. Zero has no digits and dp 0, as in Go.
    /// </summary>
    private static void FloatDigits(double v, int bitSize, out string digs, out int dp)
    {
        if (v == 0)
        {
            digs = "";
            dp = 0;
            return;
        }
        // "R" is the shortest form that round-trips at the given width.
        string r = bitSize == 32 ? ((float)v).ToString("R", CultureInfo.InvariantCulture) : v.ToString("R", CultureInfo.InvariantCulture);
        int e = r.IndexOf('E', StringComparison.Ordinal);
        string mant = e < 0 ? r : r[..e];
        int exp10 = e < 0 ? 0 : int.Parse(r.AsSpan(e + 1), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        int dot = mant.IndexOf('.', StringComparison.Ordinal);
        string intPart = dot < 0 ? mant : mant[..dot];
        string frac = dot < 0 ? "" : mant[(dot + 1)..];
        string all = intPart + frac;
        int point = intPart.Length + exp10;
        // Strip leading zeros (moving the point) and trailing zeros.
        int lead = 0;
        while (lead < all.Length - 1 && all[lead] == '0')
        {
            lead++;
        }
        all = all[lead..];
        point -= lead;
        all = all.TrimEnd('0');
        digs = all;
        dp = point;
    }

    private static void AppendE(StringBuilder sb, string digs, int dp, int prec)
    {
        sb.Append(digs.Length == 0 ? '0' : digs[0]);
        if (prec > 0)
        {
            sb.Append('.');
            int i = 1;
            int m = Math.Min(digs.Length, prec + 1);
            if (i < m)
            {
                sb.Append(digs, i, m - i);
                i = m;
            }
            for (; i <= prec; i++)
            {
                sb.Append('0');
            }
        }
        sb.Append('e');
        int exp = digs.Length == 0 ? 0 : dp - 1;
        if (exp < 0)
        {
            sb.Append('-');
            exp = -exp;
        }
        else
        {
            sb.Append('+');
        }
        if (exp < 10)
        {
            sb.Append('0').Append((char)('0' + exp));
        }
        else
        {
            sb.Append(exp.ToString(CultureInfo.InvariantCulture));
        }
    }

    private static void AppendF(StringBuilder sb, string digs, int dp, int prec)
    {
        if (dp > 0)
        {
            int m = Math.Min(digs.Length, dp);
            sb.Append(digs, 0, m);
            for (; m < dp; m++)
            {
                sb.Append('0');
            }
        }
        else
        {
            sb.Append('0');
        }
        if (prec > 0)
        {
            sb.Append('.');
            for (int i = 1; i <= prec; i++)
            {
                int j = dp + i - 1;
                sb.Append(j < 0 || j >= digs.Length ? '0' : digs[j]);
            }
        }
    }

    /// <summary>fmt %v of a float64, or of a float32 when bitSize is 32: strconv.FormatFloat(v, 'g', -1, bitSize).</summary>
    public static string FormatFloatV(double v, int bitSize = 64) => FormatFloat(v, 'g', bitSize);

    /// <summary>fmt %v of a complex128 (or complex64 when bitSize is 32): (re+imi).</summary>
    public static string FormatComplex(Complex c, int bitSize = 64)
    {
        string im = FormatFloatV(c.Imaginary, bitSize);
        if (!im.StartsWith('-') && !im.StartsWith('+'))
        {
            im = "+" + im;
        }
        return "(" + FormatFloatV(c.Real, bitSize) + im + "i)";
    }
}
