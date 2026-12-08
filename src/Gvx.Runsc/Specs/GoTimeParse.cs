// The error text of Go's time.Parse(time.RFC3339, value) (time/format.go),
// which Time.UnmarshalJSON reports for a string it cannot parse.

using System.Globalization;
using System.Text;

namespace Gvx.Specs;

/// <summary>Go's time.Parse errors for the RFC 3339 layout.</summary>
internal static class GoTimeParse
{
    private const string Layout = "2006-01-02T15:04:05Z07:00";

    /// <summary>
    /// The error Go's time.Parse(RFC3339, v) returns, or null when Go would
    /// accept v.
    /// </summary>
    public static string? Rfc3339Error(string v)
    {
        string value = v;
        string ParseErr(string layoutElem, string valueElem) =>
            $"parsing time {Quote(v)} as {Quote(Layout)}: cannot parse {Quote(valueElem)} as {Quote(layoutElem)}";
        string RangeErr(string what) => $"parsing time {Quote(v)}: {what} out of range";

        bool Skip(char p)
        {
            if (value.Length == 0 || value[0] != p)
            {
                return false;
            }
            value = value[1..];
            return true;
        }

        static bool IsDigit(string s, int i) => i < s.Length && s[i] >= '0' && s[i] <= '9';

        bool GetNum(bool fixedWidth, out int n)
        {
            n = 0;
            if (!IsDigit(value, 0))
            {
                return false;
            }
            if (!IsDigit(value, 1))
            {
                if (fixedWidth)
                {
                    return false;
                }
                n = value[0] - '0';
                value = value[1..];
                return true;
            }
            n = ((value[0] - '0') * 10) + (value[1] - '0');
            value = value[2..];
            return true;
        }

        // 2006
        string hold = value;
        if (value.Length < 4 || !IsDigit(value, 0) || !int.TryParse(value.AsSpan(0, 4), NumberStyles.None, CultureInfo.InvariantCulture, out int year))
        {
            return ParseErr("2006", hold);
        }
        value = value[4..];
        if (!Skip('-'))
        {
            return ParseErr("-", value);
        }
        hold = value;
        if (!GetNum(true, out int month))
        {
            return ParseErr("01", hold);
        }
        if (month <= 0 || month > 12)
        {
            return RangeErr("month");
        }
        if (!Skip('-'))
        {
            return ParseErr("-", value);
        }
        hold = value;
        if (!GetNum(true, out int day))
        {
            return ParseErr("02", hold);
        }
        if (!Skip('T'))
        {
            return ParseErr("T", value);
        }
        hold = value;
        if (!GetNum(false, out int hour))
        {
            return ParseErr("15", hold);
        }
        if (hour >= 24)
        {
            return RangeErr("hour");
        }
        if (!Skip(':'))
        {
            return ParseErr(":", value);
        }
        hold = value;
        if (!GetNum(true, out int min))
        {
            return ParseErr("04", hold);
        }
        if (min >= 60)
        {
            return RangeErr("minute");
        }
        if (!Skip(':'))
        {
            return ParseErr(":", value);
        }
        hold = value;
        if (!GetNum(true, out int sec))
        {
            return ParseErr("05", hold);
        }
        if (sec >= 60)
        {
            return RangeErr("second");
        }
        if (value.Length >= 2 && (value[0] == '.' || value[0] == ',') && IsDigit(value, 1))
        {
            int i = 0;
            while (i + 1 < value.Length && IsDigit(value, i + 1))
            {
                i++;
            }
            if (1 + i > 10)
            {
                return RangeErr("fractional second");
            }
            value = value[(1 + i)..];
        }

        // Z07:00
        hold = value;
        if (value.Length >= 1 && value[0] == 'Z')
        {
            value = value[1..];
        }
        else
        {
            if (value.Length < 6 || value[3] != ':')
            {
                return ParseErr("Z07:00", hold);
            }
            string sign = value[..1], hh = value[1..3], mm = value[4..6];
            value = value[6..];
            bool okH = IsDigit(hh, 0) && IsDigit(hh, 1);
            bool okM = IsDigit(mm, 0) && IsDigit(mm, 1);
            int hr = okH ? ((hh[0] - '0') * 10) + (hh[1] - '0') : 0;
            int mn = okH && okM ? ((mm[0] - '0') * 10) + (mm[1] - '0') : 0;
            if (mn > 60)
            {
                return RangeErr("time zone offset minute");
            }
            if (hr > 24)
            {
                return RangeErr("time zone offset hour");
            }
            if (!okH || !okM || (sign != "+" && sign != "-"))
            {
                return ParseErr("Z07:00", hold);
            }
        }
        if (value.Length != 0)
        {
            return $"parsing time {Quote(v)}: extra text: {Quote(value)}";
        }
        bool leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        int days = month == 2 ? (leap ? 29 : 28) : DateTime.DaysInMonth(2001, month);
        if (day < 1 || day > days)
        {
            return RangeErr("day");
        }
        return null;
    }

    // Go: time.quote, which escapes non-ASCII and control bytes as \x.
    private static string Quote(string s)
    {
        var sb = new StringBuilder("\"");
        foreach (byte c in Encoding.UTF8.GetBytes(s))
        {
            if (c >= 0x80 || c < ' ')
            {
                sb.Append("\\x").Append(c.ToString("x2", CultureInfo.InvariantCulture));
            }
            else
            {
                if (c is (byte)'"' or (byte)'\\')
                {
                    sb.Append('\\');
                }
                sb.Append((char)c);
            }
        }
        return sb.Append('"').ToString();
    }
}
