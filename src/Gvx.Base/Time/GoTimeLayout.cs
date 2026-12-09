// Port of Go's time.Time.Format (time/format.go: nextStdChunk, appendFormat,
// appendNano) for any layout. Zone names follow GoTime.GoString: "UTC" at
// offset zero, the numeric form elsewhere (the port has no zone database
// abbreviations).

using System.Text;

namespace Gvx.Time;

/// <summary>Go's time.Time.Format.</summary>
public static class GoTimeLayout
{
    private const int StdLongMonth = 1 + StdNeedDate;
    private const int StdMonth = 2 + StdNeedDate;
    private const int StdNumMonth = 3 + StdNeedDate;
    private const int StdZeroMonth = 4 + StdNeedDate;
    private const int StdLongWeekDay = 5 + StdNeedDate;
    private const int StdWeekDay = 6 + StdNeedDate;
    private const int StdDay = 7 + StdNeedDate;
    private const int StdUnderDay = 8 + StdNeedDate;
    private const int StdZeroDay = 9 + StdNeedDate;
    private const int StdUnderYearDay = 10 + StdNeedYday;
    private const int StdZeroYearDay = 11 + StdNeedYday;
    private const int StdHour = 12 + StdNeedClock;
    private const int StdHour12 = 13 + StdNeedClock;
    private const int StdZeroHour12 = 14 + StdNeedClock;
    private const int StdMinute = 15 + StdNeedClock;
    private const int StdZeroMinute = 16 + StdNeedClock;
    private const int StdSecond = 17 + StdNeedClock;
    private const int StdZeroSecond = 18 + StdNeedClock;
    private const int StdLongYear = 19 + StdNeedDate;
    private const int StdYear = 20 + StdNeedDate;
    private const int StdPM = 21 + StdNeedClock;
    private const int Stdpm = 22 + StdNeedClock;
    private const int StdTZ = 23;
    private const int StdISO8601TZ = 24;
    private const int StdISO8601SecondsTZ = 25;
    private const int StdISO8601ShortTZ = 26;
    private const int StdISO8601ColonTZ = 27;
    private const int StdISO8601ColonSecondsTZ = 28;
    private const int StdNumTZ = 29;
    private const int StdNumSecondsTz = 30;
    private const int StdNumShortTZ = 31;
    private const int StdNumColonTZ = 32;
    private const int StdNumColonSecondsTZ = 33;
    private const int StdFracSecond0 = 34;
    private const int StdFracSecond9 = 35;
    private const int StdNeedDate = 1 << 8;
    private const int StdNeedYday = 1 << 9;
    private const int StdNeedClock = 1 << 10;
    private const int StdArgShift = 16;
    private const int StdSeparatorShift = 28;
    private const int StdMask = (1 << StdArgShift) - 1;

    private static readonly int[] s_std0x = [StdZeroMonth, StdZeroDay, StdZeroHour12, StdZeroMinute, StdZeroSecond, StdYear];

    private static readonly string[] s_longDayNames = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

    private static readonly string[] s_longMonthNames =
        ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

    /// <summary>t.Format(layout).</summary>
    public static string Format(GoTime t, string layout)
    {
        int offset = t.ZoneOffset();
        long abs = t.Unix() + offset;
        long days = Math.DivRem(abs, 86400, out long sod);
        if (sod < 0)
        {
            sod += 86400;
            days--;
        }
        bool haveDate = false;
        long year = 0;
        int month = 0, day = 0, yday = 0;
        var b = new StringBuilder(layout.Length + 10);
        while (layout.Length > 0)
        {
            (string prefix, int std, string suffix) = NextStdChunk(layout);
            b.Append(prefix);
            if (std == 0)
            {
                break;
            }
            layout = suffix;
            if (!haveDate && (std & (StdNeedDate | StdNeedYday)) != 0)
            {
                (year, month, day, yday) = Civil(days);
                haveDate = true;
            }
            int hour = (int)(sod / 3600), min = (int)(sod % 3600 / 60), sec = (int)(sod % 60);
            switch (std & StdMask)
            {
                case StdYear:
                    AppendInt(b, Math.Abs(year) % 100, 2);
                    break;
                case StdLongYear:
                    AppendInt(b, year, 4);
                    break;
                case StdMonth:
                    b.Append(s_longMonthNames[month - 1].AsSpan(0, 3));
                    break;
                case StdLongMonth:
                    b.Append(s_longMonthNames[month - 1]);
                    break;
                case StdNumMonth:
                    AppendInt(b, month, 0);
                    break;
                case StdZeroMonth:
                    AppendInt(b, month, 2);
                    break;
                case StdWeekDay:
                    b.Append(s_longDayNames[Weekday(days)].AsSpan(0, 3));
                    break;
                case StdLongWeekDay:
                    b.Append(s_longDayNames[Weekday(days)]);
                    break;
                case StdDay:
                    AppendInt(b, day, 0);
                    break;
                case StdUnderDay:
                    if (day < 10)
                    {
                        b.Append(' ');
                    }
                    AppendInt(b, day, 0);
                    break;
                case StdZeroDay:
                    AppendInt(b, day, 2);
                    break;
                case StdUnderYearDay:
                    if (yday < 100)
                    {
                        b.Append(' ');
                        if (yday < 10)
                        {
                            b.Append(' ');
                        }
                    }
                    AppendInt(b, yday, 0);
                    break;
                case StdZeroYearDay:
                    AppendInt(b, yday, 3);
                    break;
                case StdHour:
                    AppendInt(b, hour, 2);
                    break;
                case StdHour12:
                    AppendInt(b, hour % 12 == 0 ? 12 : hour % 12, 0);
                    break;
                case StdZeroHour12:
                    AppendInt(b, hour % 12 == 0 ? 12 : hour % 12, 2);
                    break;
                case StdMinute:
                    AppendInt(b, min, 0);
                    break;
                case StdZeroMinute:
                    AppendInt(b, min, 2);
                    break;
                case StdSecond:
                    AppendInt(b, sec, 0);
                    break;
                case StdZeroSecond:
                    AppendInt(b, sec, 2);
                    break;
                case StdPM:
                    b.Append(hour >= 12 ? "PM" : "AM");
                    break;
                case Stdpm:
                    b.Append(hour >= 12 ? "pm" : "am");
                    break;
                case StdISO8601TZ or StdISO8601ColonTZ or StdISO8601SecondsTZ or StdISO8601ShortTZ or StdISO8601ColonSecondsTZ
                    or StdNumTZ or StdNumColonTZ or StdNumSecondsTz or StdNumShortTZ or StdNumColonSecondsTZ:
                {
                    if (offset == 0 && std is StdISO8601TZ or StdISO8601ColonTZ or StdISO8601SecondsTZ or StdISO8601ShortTZ or StdISO8601ColonSecondsTZ)
                    {
                        b.Append('Z');
                        break;
                    }
                    int zone = offset / 60;
                    int absoffset = offset;
                    if (zone < 0)
                    {
                        b.Append('-');
                        zone = -zone;
                        absoffset = -absoffset;
                    }
                    else
                    {
                        b.Append('+');
                    }
                    AppendInt(b, zone / 60, 2);
                    if (std is StdISO8601ColonTZ or StdNumColonTZ or StdISO8601ColonSecondsTZ or StdNumColonSecondsTZ)
                    {
                        b.Append(':');
                    }
                    if (std != StdNumShortTZ && std != StdISO8601ShortTZ)
                    {
                        AppendInt(b, zone % 60, 2);
                    }
                    if (std is StdISO8601SecondsTZ or StdNumSecondsTz or StdNumColonSecondsTZ or StdISO8601ColonSecondsTZ)
                    {
                        if (std is StdNumColonSecondsTZ or StdISO8601ColonSecondsTZ)
                        {
                            b.Append(':');
                        }
                        AppendInt(b, absoffset % 60, 2);
                    }
                    break;
                }
                case StdTZ:
                {
                    if (offset == 0)
                    {
                        b.Append("UTC");
                        break;
                    }
                    int zone = offset / 60;
                    if (zone < 0)
                    {
                        b.Append('-');
                        zone = -zone;
                    }
                    else
                    {
                        b.Append('+');
                    }
                    AppendInt(b, zone / 60, 2);
                    AppendInt(b, zone % 60, 2);
                    break;
                }
                case StdFracSecond0:
                case StdFracSecond9:
                    AppendNano(b, t.Nanosecond(), std);
                    break;
            }
        }
        return b.ToString();
    }

    private static int Weekday(long days)
    {
        // 1970-01-01 was a Thursday.
        long w = (days + 4) % 7;
        return (int)(w < 0 ? w + 7 : w);
    }

    private static (long Year, int Month, int Day, int Yday) Civil(long days)
    {
        // Howard Hinnant's days_from_civil inverse.
        long z = days + 719468;
        long era = (z >= 0 ? z : z - 146096) / 146097;
        long doe = z - (era * 146097);
        long yoe = (doe - (doe / 1460) + (doe / 36524) - (doe / 146096)) / 365;
        long y = yoe + (era * 400);
        long doy = doe - ((365 * yoe) + (yoe / 4) - (yoe / 100));
        long mp = ((5 * doy) + 2) / 153;
        int d = (int)(doy - (((153 * mp) + 2) / 5) + 1);
        int m = (int)(mp < 10 ? mp + 3 : mp - 9);
        if (m <= 2)
        {
            y++;
        }
        bool leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
        int[] cum = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
        int yday = cum[m - 1] + d + (leap && m > 2 ? 1 : 0);
        return (y, m, d, yday);
    }

    private static void AppendInt(StringBuilder b, long x, int width)
    {
        ulong u = (ulong)x;
        if (x < 0)
        {
            b.Append('-');
            u = (ulong)-x;
        }
        string s = u.ToString(System.Globalization.CultureInfo.InvariantCulture);
        for (int w = s.Length; w < width; w++)
        {
            b.Append('0');
        }
        b.Append(s);
    }

    private static void AppendNano(StringBuilder b, int nanosec, int std)
    {
        bool trim = (std & StdMask) == StdFracSecond9;
        int n = (std >> StdArgShift) & 0xfff;
        if (trim && (n == 0 || nanosec == 0))
        {
            return;
        }
        char dot = ((std >> StdSeparatorShift) & 0xf) == 0 ? '.' : ',';
        int start = b.Length;
        b.Append(dot);
        AppendInt(b, nanosec, 9);
        if (n < 9)
        {
            b.Length -= 9 - n;
        }
        if (trim)
        {
            while (b.Length > start && b[^1] == '0')
            {
                b.Length--;
            }
            if (b.Length > start && b[^1] == dot)
            {
                b.Length--;
            }
        }
    }

    private static bool StartsWithLowerCase(string s, int i) => i < s.Length && s[i] >= 'a' && s[i] <= 'z';

    private static bool IsDigit(string s, int i) => i < s.Length && s[i] >= '0' && s[i] <= '9';

    private static bool At(string s, int i, string w) => s.Length >= i + w.Length && string.CompareOrdinal(s, i, w, 0, w.Length) == 0;

    private static (string Prefix, int Std, string Suffix) NextStdChunk(string layout)
    {
        for (int i = 0; i < layout.Length; i++)
        {
            char c = layout[i];
            switch (c)
            {
                case 'J':
                    if (At(layout, i, "Jan"))
                    {
                        if (At(layout, i, "January"))
                        {
                            return (layout[..i], StdLongMonth, layout[(i + 7)..]);
                        }
                        if (!StartsWithLowerCase(layout, i + 3))
                        {
                            return (layout[..i], StdMonth, layout[(i + 3)..]);
                        }
                    }
                    break;
                case 'M':
                    if (layout.Length >= i + 3)
                    {
                        if (At(layout, i, "Mon"))
                        {
                            if (At(layout, i, "Monday"))
                            {
                                return (layout[..i], StdLongWeekDay, layout[(i + 6)..]);
                            }
                            if (!StartsWithLowerCase(layout, i + 3))
                            {
                                return (layout[..i], StdWeekDay, layout[(i + 3)..]);
                            }
                        }
                        if (At(layout, i, "MST"))
                        {
                            return (layout[..i], StdTZ, layout[(i + 3)..]);
                        }
                    }
                    break;
                case '0':
                    if (layout.Length >= i + 2 && layout[i + 1] >= '1' && layout[i + 1] <= '6')
                    {
                        return (layout[..i], s_std0x[layout[i + 1] - '1'], layout[(i + 2)..]);
                    }
                    if (layout.Length >= i + 3 && layout[i + 1] == '0' && layout[i + 2] == '2')
                    {
                        return (layout[..i], StdZeroYearDay, layout[(i + 3)..]);
                    }
                    break;
                case '1':
                    if (layout.Length >= i + 2 && layout[i + 1] == '5')
                    {
                        return (layout[..i], StdHour, layout[(i + 2)..]);
                    }
                    return (layout[..i], StdNumMonth, layout[(i + 1)..]);
                case '2':
                    if (At(layout, i, "2006"))
                    {
                        return (layout[..i], StdLongYear, layout[(i + 4)..]);
                    }
                    return (layout[..i], StdDay, layout[(i + 1)..]);
                case '_':
                    if (layout.Length >= i + 2 && layout[i + 1] == '2')
                    {
                        if (At(layout, i + 1, "2006"))
                        {
                            return (layout[..(i + 1)], StdLongYear, layout[(i + 5)..]);
                        }
                        return (layout[..i], StdUnderDay, layout[(i + 2)..]);
                    }
                    if (layout.Length >= i + 3 && layout[i + 1] == '_' && layout[i + 2] == '2')
                    {
                        return (layout[..i], StdUnderYearDay, layout[(i + 3)..]);
                    }
                    break;
                case '3':
                    return (layout[..i], StdHour12, layout[(i + 1)..]);
                case '4':
                    return (layout[..i], StdMinute, layout[(i + 1)..]);
                case '5':
                    return (layout[..i], StdSecond, layout[(i + 1)..]);
                case 'P':
                    if (layout.Length >= i + 2 && layout[i + 1] == 'M')
                    {
                        return (layout[..i], StdPM, layout[(i + 2)..]);
                    }
                    break;
                case 'p':
                    if (layout.Length >= i + 2 && layout[i + 1] == 'm')
                    {
                        return (layout[..i], Stdpm, layout[(i + 2)..]);
                    }
                    break;
                case '-':
                    if (At(layout, i, "-070000"))
                    {
                        return (layout[..i], StdNumSecondsTz, layout[(i + 7)..]);
                    }
                    if (At(layout, i, "-07:00:00"))
                    {
                        return (layout[..i], StdNumColonSecondsTZ, layout[(i + 9)..]);
                    }
                    if (At(layout, i, "-0700"))
                    {
                        return (layout[..i], StdNumTZ, layout[(i + 5)..]);
                    }
                    if (At(layout, i, "-07:00"))
                    {
                        return (layout[..i], StdNumColonTZ, layout[(i + 6)..]);
                    }
                    if (At(layout, i, "-07"))
                    {
                        return (layout[..i], StdNumShortTZ, layout[(i + 3)..]);
                    }
                    break;
                case 'Z':
                    if (At(layout, i, "Z070000"))
                    {
                        return (layout[..i], StdISO8601SecondsTZ, layout[(i + 7)..]);
                    }
                    if (At(layout, i, "Z07:00:00"))
                    {
                        return (layout[..i], StdISO8601ColonSecondsTZ, layout[(i + 9)..]);
                    }
                    if (At(layout, i, "Z0700"))
                    {
                        return (layout[..i], StdISO8601TZ, layout[(i + 5)..]);
                    }
                    if (At(layout, i, "Z07:00"))
                    {
                        return (layout[..i], StdISO8601ColonTZ, layout[(i + 6)..]);
                    }
                    if (At(layout, i, "Z07"))
                    {
                        return (layout[..i], StdISO8601ShortTZ, layout[(i + 3)..]);
                    }
                    break;
                case '.':
                case ',':
                    if (i + 1 < layout.Length && (layout[i + 1] == '0' || layout[i + 1] == '9'))
                    {
                        char ch = layout[i + 1];
                        int j = i + 1;
                        while (j < layout.Length && layout[j] == ch)
                        {
                            j++;
                        }
                        if (!IsDigit(layout, j))
                        {
                            int code = layout[i + 1] == '9' ? StdFracSecond9 : StdFracSecond0;
                            int sep = c == '.' ? 0 : 1;
                            int std = code | ((j - (i + 1)) << StdArgShift) | (sep << StdSeparatorShift);
                            return (layout[..i], std, layout[j..]);
                        }
                    }
                    break;
            }
        }
        return (layout, 0, "");
    }
}
