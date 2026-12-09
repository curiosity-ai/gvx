// metav1.Time's JSON form (k8s.io/apimachinery pkg/apis/meta/v1/time.go):
// UnmarshalJSON parses with Go's time.Parse(time.RFC3339, s) and
// MarshalJSON writes the UTC time with second precision, or null for the
// zero time. TryParseRfc3339 follows the general parser of Go's
// time/format.go for that layout, which accepts everything its RFC 3339
// fast path accepts: a one-digit hour, a comma before the fraction, any
// number of fraction digits, and zone offsets up to 24:60.

using System.Globalization;
using System.Text;

namespace Gvx.Webhook;

/// <summary>An instant as Unix seconds and nanoseconds.</summary>
internal sealed class MetaTime(long unixSec, int nsec)
{
    // Seconds from 0001-01-01 to 1970-01-01: Go's zero Time.
    private const long ZeroUnix = -62135596800;

    public long UnixSec { get; } = unixSec;

    public int Nsec { get; } = nsec;

    /// <summary>Go: Time.IsZero.</summary>
    public bool IsZero => UnixSec == ZeroUnix && Nsec == 0;

    /// <summary>Go: time.Parse(time.RFC3339, s). Returns false where Go returns an error.</summary>
    public static bool TryParseRfc3339(string s, out MetaTime? t)
    {
        t = null;
        byte[] v = Encoding.UTF8.GetBytes(s);
        int p = 0;
        bool Digit(int i) => i < v.Length && v[i] >= '0' && v[i] <= '9';
        bool Lit(char c)
        {
            if (p < v.Length && v[p] == c)
            {
                p++;
                return true;
            }
            return false;
        }
        bool GetNum(bool fix, out int n)
        {
            n = 0;
            if (!Digit(p))
            {
                return false;
            }
            if (!Digit(p + 1))
            {
                if (fix)
                {
                    return false;
                }
                n = v[p] - '0';
                p++;
                return true;
            }
            n = ((v[p] - '0') * 10) + (v[p + 1] - '0');
            p += 2;
            return true;
        }

        // 2006: four bytes that start with a digit and read as an integer.
        if (v.Length < 4 || !Digit(0) || !Digit(1) || !Digit(2) || !Digit(3))
        {
            return false;
        }
        int year = int.Parse(s.AsSpan(0, 4), NumberStyles.None, CultureInfo.InvariantCulture);
        p = 4;
        if (!Lit('-') || !GetNum(true, out int month) || month < 1 || month > 12)
        {
            return false;
        }
        if (!Lit('-') || !GetNum(true, out int day))
        {
            return false;
        }
        if (!Lit('T') || !GetNum(false, out int hour) || hour >= 24)
        {
            return false;
        }
        if (!Lit(':') || !GetNum(true, out int min) || min >= 60)
        {
            return false;
        }
        if (!Lit(':') || !GetNum(true, out int sec) || sec >= 60)
        {
            return false;
        }
        int nsec = 0;
        if (p + 1 < v.Length && (v[p] == '.' || v[p] == ',') && Digit(p + 1))
        {
            int n = 2;
            while (Digit(p + n))
            {
                n++;
            }
            // Go: parseNanoseconds keeps nine digits.
            int nb = Math.Min(n, 10);
            int ns = 0;
            for (int i = 1; i < nb; i++)
            {
                ns = (ns * 10) + (v[p + i] - '0');
            }
            for (int i = 0; i < 10 - nb; i++)
            {
                ns *= 10;
            }
            nsec = ns;
            p += n;
        }
        int offset = 0;
        if (p < v.Length && v[p] == 'Z')
        {
            p++;
        }
        else
        {
            if (v.Length - p < 6 || v[p + 3] != ':')
            {
                return false;
            }
            byte sign = v[p];
            int hp = p + 1;
            int mp = p + 4;
            bool okH = Digit(hp) && Digit(hp + 1);
            bool okM = Digit(mp) && Digit(mp + 1);
            if (!okH || !okM)
            {
                return false;
            }
            int hr = ((v[hp] - '0') * 10) + (v[hp + 1] - '0');
            int mm = ((v[mp] - '0') * 10) + (v[mp + 1] - '0');
            if (hr > 24 || mm > 60)
            {
                return false;
            }
            offset = ((hr * 60) + mm) * 60;
            if (sign == '-')
            {
                offset = -offset;
            }
            else if (sign != '+')
            {
                return false;
            }
            p += 6;
        }
        if (p != v.Length)
        {
            return false;
        }
        if (day < 1 || day > DaysIn(month, year))
        {
            return false;
        }
        long days = DaysFromCivil(year, month, day);
        long unix = (days * 86400) + (hour * 3600) + (min * 60) + sec - offset;
        t = new MetaTime(unix, nsec);
        return true;
    }

    private static int DaysIn(int month, int year)
    {
        if (month == 2)
        {
            return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) ? 29 : 28;
        }
        return month is 4 or 6 or 9 or 11 ? 30 : 31;
    }

    // Days since 1970-01-01 of a proleptic Gregorian date.
    private static long DaysFromCivil(long y, long m, long d)
    {
        y -= m <= 2 ? 1 : 0;
        long era = (y >= 0 ? y : y - 399) / 400;
        long yoe = y - (era * 400);
        long doy = ((153 * (m + (m > 2 ? -3 : 9))) + 2) / 5 + d - 1;
        long doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy;
        return (era * 146097) + doe - 719468;
    }

    /// <summary>The UTC time as Go's RFC 3339 layout prints it, without fractional seconds.</summary>
    public string FormatRfc3339Utc()
    {
        long secs = UnixSec;
        long days = Math.DivRem(secs, 86400, out long rem);
        if (rem < 0)
        {
            rem += 86400;
            days--;
        }
        // Civil from days (Howard Hinnant's algorithm).
        long z = days + 719468;
        long era = (z >= 0 ? z : z - 146096) / 146097;
        long doe = z - (era * 146097);
        long yoe = (doe - (doe / 1460) + (doe / 36524) - (doe / 146096)) / 365;
        long y = yoe + (era * 400);
        long doy = doe - ((365 * yoe) + (yoe / 4) - (yoe / 100));
        long mp = ((5 * doy) + 2) / 153;
        long d = doy - (((153 * mp) + 2) / 5) + 1;
        long m = mp < 10 ? mp + 3 : mp - 9;
        if (m <= 2)
        {
            y++;
        }
        var sb = new StringBuilder(24);
        // Go: appendInt(b, year, 4) pads the magnitude to four digits.
        if (y < 0)
        {
            sb.Append('-');
        }
        sb.Append(Math.Abs(y).ToString("D4", CultureInfo.InvariantCulture));
        sb.Append('-').Append(m.ToString("D2", CultureInfo.InvariantCulture));
        sb.Append('-').Append(d.ToString("D2", CultureInfo.InvariantCulture));
        sb.Append('T').Append((rem / 3600).ToString("D2", CultureInfo.InvariantCulture));
        sb.Append(':').Append((rem / 60 % 60).ToString("D2", CultureInfo.InvariantCulture));
        sb.Append(':').Append((rem % 60).ToString("D2", CultureInfo.InvariantCulture));
        sb.Append('Z');
        return sb.ToString();
    }
}
