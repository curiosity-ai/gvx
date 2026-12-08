// Port of the shortest-representation paths of Go's strconv.AppendFloat
// (strconv/ftoa.go) for the 'e', 'f', and 'g' formats with precision -1.

using System.Globalization;
using System.Text;

namespace Gvx.Proto;

/// <summary>Go float formatting with the shortest round-trip digits.</summary>
internal static class GoFloat
{
    /// <summary>
    /// Go: strconv.FormatFloat(v, fmt, -1, bitSize) for fmt 'e', 'f', or 'g'.
    /// NaN and infinities print as Go does ("NaN", "+Inf", "-Inf").
    /// </summary>
    public static string Format(double v, char fmt, int bitSize)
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
        Digits(Math.Abs(v), bitSize, out string digs, out int dp);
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
    private static void Digits(double v, int bitSize, out string digs, out int dp)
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
}
