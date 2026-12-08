// Port of the Go standard library function time.ParseDuration
// (go1.27 src/time/format.go: ParseDuration, leadingInt, leadingFraction,
// quote). It works on the UTF-8 bytes of the input, as Go does.

using System.Text;
using Gvx.Errors;

namespace Gvx.Time;

/// <summary>Go time.ParseDuration.</summary>
public static class DurationParser
{
    /// <summary>
    /// Parses a duration string such as "300ms", "-1.5h", or "2h45m".
    /// Returns null on success, or the Go error ("time: invalid duration \"x\"").
    /// </summary>
    public static GoError? Parse(string s, out Duration d)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        return Parse(b, out d);
    }

    /// <summary>Parses the UTF-8 bytes of a duration string.</summary>
    public static GoError? Parse(ReadOnlySpan<byte> orig, out Duration d)
    {
        d = default;
        ReadOnlySpan<byte> s = orig;
        ulong total = 0;
        bool neg = false;
        if (s.Length > 0 && (s[0] == '-' || s[0] == '+'))
        {
            neg = s[0] == '-';
            s = s[1..];
        }
        if (s.Length == 1 && s[0] == '0')
        {
            return null;
        }
        if (s.Length == 0)
        {
            return Error("invalid duration", orig);
        }
        while (s.Length > 0)
        {
            ulong f = 0;
            double scale = 1;
            if (!(s[0] == '.' || (s[0] >= '0' && s[0] <= '9')))
            {
                return Error("invalid duration", orig);
            }
            int pl = s.Length;
            if (!LeadingInt(ref s, out ulong v))
            {
                return Error("invalid duration", orig);
            }
            bool pre = pl != s.Length;
            bool post = false;
            if (s.Length > 0 && s[0] == '.')
            {
                s = s[1..];
                pl = s.Length;
                LeadingFraction(ref s, out f, out scale);
                post = pl != s.Length;
            }
            if (!pre && !post)
            {
                return Error("invalid duration", orig);
            }
            int i = 0;
            for (; i < s.Length; i++)
            {
                byte c = s[i];
                if (c == '.' || (c >= '0' && c <= '9'))
                {
                    break;
                }
            }
            if (i == 0)
            {
                return Error("missing unit in duration", orig);
            }
            ReadOnlySpan<byte> u = s[..i];
            s = s[i..];
            ulong unit = Unit(u);
            if (unit == 0)
            {
                return new GoError("time: unknown unit " + Quote(u) + " in duration " + Quote(orig));
            }
            if (v > (1UL << 63) / unit)
            {
                return Error("invalid duration", orig);
            }
            v *= unit;
            if (f > 0)
            {
                v += GoFloatToUint64((double)f * ((double)unit / scale));
                if (v > 1UL << 63)
                {
                    return Error("invalid duration", orig);
                }
            }
            total += v;
            if (total > 1UL << 63)
            {
                return Error("invalid duration", orig);
            }
        }
        if (neg)
        {
            d = new Duration(-(long)total);
            return null;
        }
        if (total > (1UL << 63) - 1)
        {
            return Error("invalid duration", orig);
        }
        d = new Duration((long)total);
        return null;
    }

    // The fraction term is at most 3.6e12 (one hour in ns), so the
    // conversion never saturates; this matches Go's uint64(float64).
    private static ulong GoFloatToUint64(double x) => (ulong)x;

    private static ulong Unit(ReadOnlySpan<byte> u)
    {
        if (u.SequenceEqual("ns"u8)) return Duration.NanosecondNs;
        if (u.SequenceEqual("us"u8) || u.SequenceEqual("µs"u8) || u.SequenceEqual("μs"u8)) return Duration.MicrosecondNs;
        if (u.SequenceEqual("ms"u8)) return Duration.MillisecondNs;
        if (u.SequenceEqual("s"u8)) return Duration.SecondNs;
        if (u.SequenceEqual("m"u8)) return Duration.MinuteNs;
        if (u.SequenceEqual("h"u8)) return Duration.HourNs;
        return 0;
    }

    private static bool LeadingInt(ref ReadOnlySpan<byte> s, out ulong x)
    {
        x = 0;
        int i = 0;
        for (; i < s.Length; i++)
        {
            byte c = s[i];
            if (c < '0' || c > '9')
            {
                break;
            }
            if (x > (1UL << 63) / 10)
            {
                return false;
            }
            x = x * 10 + c - '0';
            if (x > 1UL << 63)
            {
                return false;
            }
        }
        s = s[i..];
        return true;
    }

    private static void LeadingFraction(ref ReadOnlySpan<byte> s, out ulong x, out double scale)
    {
        x = 0;
        scale = 1;
        int i = 0;
        bool overflow = false;
        for (; i < s.Length; i++)
        {
            byte c = s[i];
            if (c < '0' || c > '9')
            {
                break;
            }
            if (overflow)
            {
                continue;
            }
            if (x > ((1UL << 63) - 1) / 10)
            {
                overflow = true;
                continue;
            }
            ulong y = x * 10 + c - '0';
            if (y > 1UL << 63)
            {
                overflow = true;
                continue;
            }
            x = y;
            scale *= 10;
        }
        s = s[i..];
    }

    private static GoError Error(string message, ReadOnlySpan<byte> value) =>
        new("time: " + message + " " + Quote(value));

    /// <summary>time.quote: escapes non-ASCII and control bytes as \xNN.</summary>
    private static string Quote(ReadOnlySpan<byte> s)
    {
        const string LowerHex = "0123456789abcdef";
        var sb = new StringBuilder(s.Length + 2);
        sb.Append('"');
        int i = 0;
        while (i < s.Length)
        {
            byte c = s[i];
            if (c >= 0x80 || c < ' ')
            {
                // Go ranges over runes: a valid multi-byte rune escapes all its
                // bytes, an invalid byte escapes alone (or as a 3-byte
                // RuneError sequence if one follows, which is the same).
                int width = 1;
                if (c >= 0x80 && System.Text.Rune.DecodeFromUtf8(s[i..], out _, out int n) == System.Buffers.OperationStatus.Done)
                {
                    width = n;
                }
                for (int j = 0; j < width; j++)
                {
                    sb.Append("\\x").Append(LowerHex[s[i + j] >> 4]).Append(LowerHex[s[i + j] & 0xF]);
                }
                i += width;
            }
            else
            {
                if (c == '"' || c == '\\')
                {
                    sb.Append('\\');
                }
                sb.Append((char)c);
                i++;
            }
        }
        sb.Append('"');
        return sb.ToString();
    }
}
