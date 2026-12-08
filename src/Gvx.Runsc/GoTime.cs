// Port of time.ParseDuration and its error text (Go time/format.go).

using System.Text;

namespace Gvx.Runsc;

internal static class GoTime
{
    private static readonly Dictionary<string, ulong> s_unitMap = new(StringComparer.Ordinal)
    {
        ["ns"] = 1,
        ["us"] = 1_000,
        [Encoding.UTF8.GetString([0xc2, 0xb5]) + "s"] = 1_000, // U+00B5 micro sign
        [Encoding.UTF8.GetString([0xce, 0xbc]) + "s"] = 1_000, // U+03BC Greek small letter mu
        ["ms"] = 1_000_000,
        ["s"] = 1_000_000_000,
        ["m"] = 60_000_000_000,
        ["h"] = 3_600_000_000_000,
    };

    /// <summary>
    /// Parses a Go duration such as "300ms", "-1.5h", or "2h45m" into
    /// nanoseconds. Returns false and Go's error text on failure.
    /// </summary>
    public static bool TryParseDuration(string orig, out long d, out string err)
    {
        // The grammar is [-+]?([0-9]*(\.[0-9]*)?[a-z]+)+ over UTF-8 bytes.
        byte[] s = Encoding.UTF8.GetBytes(orig);
        int p = 0;
        ulong total = 0;
        bool neg = false;
        d = 0;
        err = "";
        if (s.Length > 0 && (s[0] == '-' || s[0] == '+'))
        {
            neg = s[0] == '-';
            p = 1;
        }
        if (s.Length - p == 1 && s[p] == '0')
        {
            return true;
        }
        if (p == s.Length)
        {
            err = Error("invalid duration", orig);
            return false;
        }
        while (p < s.Length)
        {
            ulong v = 0, f = 0;
            double scale = 1;
            if (!(s[p] == '.' || (s[p] >= '0' && s[p] <= '9')))
            {
                err = Error("invalid duration", orig);
                return false;
            }
            int pl = p;
            // leadingInt
            for (; p < s.Length && s[p] >= '0' && s[p] <= '9'; p++)
            {
                if (v > (1UL << 63) / 10)
                {
                    err = Error("invalid duration", orig);
                    return false;
                }
                v = v * 10 + (ulong)(s[p] - '0');
                if (v > 1UL << 63)
                {
                    err = Error("invalid duration", orig);
                    return false;
                }
            }
            bool pre = pl != p;
            bool post = false;
            if (p < s.Length && s[p] == '.')
            {
                p++;
                int fl = p;
                bool overflow = false;
                for (; p < s.Length && s[p] >= '0' && s[p] <= '9'; p++)
                {
                    if (overflow)
                    {
                        continue;
                    }
                    if (f > ((1UL << 63) - 1) / 10)
                    {
                        overflow = true;
                        continue;
                    }
                    ulong y = f * 10 + (ulong)(s[p] - '0');
                    if (y > 1UL << 63)
                    {
                        overflow = true;
                        continue;
                    }
                    f = y;
                    scale *= 10;
                }
                post = fl != p;
            }
            if (!pre && !post)
            {
                err = Error("invalid duration", orig);
                return false;
            }
            int us = p;
            while (p < s.Length && !(s[p] == '.' || (s[p] >= '0' && s[p] <= '9')))
            {
                p++;
            }
            if (p == us)
            {
                err = Error("missing unit in duration", orig);
                return false;
            }
            string u = Encoding.UTF8.GetString(s, us, p - us);
            if (!s_unitMap.TryGetValue(u, out ulong unit) || !Encoding.UTF8.GetBytes(u).AsSpan().SequenceEqual(s.AsSpan(us, p - us)))
            {
                err = Error("unknown unit " + Quote(s.AsSpan(us, p - us)) + " in duration", orig);
                return false;
            }
            if (v > (1UL << 63) / unit)
            {
                err = Error("invalid duration", orig);
                return false;
            }
            v *= unit;
            if (f > 0)
            {
                // float64 keeps fractions of hours nanosecond accurate.
                v += (ulong)(f * (unit / scale));
                if (v > 1UL << 63)
                {
                    err = Error("invalid duration", orig);
                    return false;
                }
            }
            total += v;
            if (total > 1UL << 63)
            {
                err = Error("invalid duration", orig);
                return false;
            }
        }
        if (neg)
        {
            d = -(long)total;
            return true;
        }
        if (total > (1UL << 63) - 1)
        {
            err = Error("invalid duration", orig);
            return false;
        }
        d = (long)total;
        return true;
    }

    private static string Error(string message, string orig) => "time: " + message + " " + Quote(Encoding.UTF8.GetBytes(orig));

    /// <summary>Go time's quote: non-ASCII and control bytes become \x escapes.</summary>
    private static string Quote(ReadOnlySpan<byte> s)
    {
        var sb = new StringBuilder("\"");
        foreach (byte b in s)
        {
            if (b >= 0x80 || b < 0x20)
            {
                sb.Append("\\x").Append("0123456789abcdef"[b >> 4]).Append("0123456789abcdef"[b & 0xf]);
                continue;
            }
            if (b is (byte)'"' or (byte)'\\')
            {
                sb.Append('\\');
            }
            sb.Append((char)b);
        }
        return sb.Append('"').ToString();
    }
}
