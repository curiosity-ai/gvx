// Port of the parts of Go's time.Time that pkg/timing and runsc/starttime use:
// construction, monotonic-aware comparison and subtraction, the clock layouts
// "15:04:05.000000000" and "15:04:05.000000", and RFC 3339 JSON encoding.
//
// System.DateTime has 100 ns ticks and no monotonic reading, so it cannot
// reproduce Go's results.

using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;

namespace Gvx.Time;

/// <summary>A Go time.Time location kind.</summary>
public enum GoLocationKind : byte
{
    /// <summary>time.UTC (the zero Time's location).</summary>
    Utc,

    /// <summary>time.Local, the host time zone.</summary>
    Local,

    /// <summary>A fixed offset from UTC, as time.Parse returns for foreign offsets.</summary>
    Fixed,
}

/// <summary>
/// An instant with nanosecond precision, an optional monotonic clock reading,
/// and a location (Go: time.Time).
/// </summary>
public readonly struct GoTime : IEquatable<GoTime>
{
    // Seconds from 0001-01-01 UTC to 1970-01-01 UTC (Go: unixToInternal).
    private const long UnixToInternal = 62135596800;

    // Seconds from 0001-01-01 to 1885-01-01 (Go: wallToInternal). Go keeps a
    // monotonic reading only while the wall second, counted from 1885, fits
    // in 33 bits.
    private const long WallToInternal = 59453308800;
    private const long MaxPackedWallSec = (1L << 33) - 1;

    private const long NsPerSec = 1_000_000_000;

    private static readonly long s_monoBase = Stopwatch.GetTimestamp();

    private readonly long _sec;
    private readonly int _nsec;
    private readonly bool _hasMono;
    private readonly GoLocationKind _loc;
    private readonly int _offset;
    private readonly long _mono;

    private GoTime(long sec, int nsec, bool hasMono, long mono, GoLocationKind loc, int offset)
    {
        _sec = sec;
        _nsec = nsec;
        _hasMono = hasMono;
        _mono = mono;
        _loc = loc;
        _offset = offset;
    }

    /// <summary>The current local time with a monotonic reading (Go: time.Now).</summary>
    public static GoTime Now()
    {
        long ticks = DateTime.UtcNow.Ticks;
        long mono = (long)((Stopwatch.GetTimestamp() - s_monoBase) * (1e9 / Stopwatch.Frequency)) + 1;
        return new GoTime(ticks / TimeSpan.TicksPerSecond, (int)(ticks % TimeSpan.TicksPerSecond * 100), true, mono, GoLocationKind.Local, 0);
    }

    /// <summary>The local time sec seconds and nsec nanoseconds after the Unix epoch (Go: time.Unix).</summary>
    public static GoTime FromUnix(long sec, long nsec)
    {
        (sec, nsec) = NormalizeUnix(sec, nsec);
        return new GoTime(sec + UnixToInternal, (int)nsec, false, 0, GoLocationKind.Local, 0);
    }

    /// <summary>Moves whole seconds out of nsec so that 0 &lt;= nsec &lt; 1e9, as time.Unix does.</summary>
    public static (long Sec, long Nsec) NormalizeUnix(long sec, long nsec)
    {
        if (nsec < 0 || nsec >= NsPerSec)
        {
            long n = nsec / NsPerSec;
            sec += n;
            nsec -= n * NsPerSec;
            if (nsec < 0)
            {
                nsec += NsPerSec;
                sec--;
            }
        }
        return (sec, nsec);
    }

    /// <summary>Like FromUnix, in UTC.</summary>
    public static GoTime FromUnixUtc(long sec, long nsec) => FromUnix(sec, nsec).UTC();

    /// <summary>The location kind.</summary>
    public GoLocationKind Location => _loc;

    /// <summary>Whether the time carries a monotonic clock reading.</summary>
    public bool HasMonotonic => _hasMono;

    /// <summary>Reports whether this is the zero time, 0001-01-01 00:00:00 UTC.</summary>
    public bool IsZero() => _sec == 0 && _nsec == 0;

    /// <summary>Seconds since the Unix epoch.</summary>
    public long Unix() => _sec - UnixToInternal;

    /// <summary>Nanoseconds since the Unix epoch; wraps outside about 1678 to 2262, as in Go.</summary>
    public long UnixNano() => ((_sec - UnixToInternal) * NsPerSec) + _nsec;

    /// <summary>The nanosecond within the second.</summary>
    public int Nanosecond() => _nsec;

    /// <summary>The same instant in UTC, without a monotonic reading.</summary>
    public GoTime UTC() => new(_sec, _nsec, false, 0, GoLocationKind.Utc, 0);

    /// <summary>The same instant in the local zone, without a monotonic reading.</summary>
    public GoTime Local() => new(_sec, _nsec, false, 0, GoLocationKind.Local, 0);

    /// <summary>The same instant at a fixed offset in seconds east of UTC.</summary>
    public GoTime InFixedZone(int offsetSeconds) => new(_sec, _nsec, false, 0, GoLocationKind.Fixed, offsetSeconds);

    /// <summary>Returns t without its monotonic reading (Go: t.Round(0)).</summary>
    public GoTime StripMonotonic() => new(_sec, _nsec, false, 0, _loc, _offset);

    /// <summary>Adds d nanoseconds, as Go's Time.Add does.</summary>
    public GoTime Add(long d)
    {
        long dsec = d / NsPerSec;
        long nsec = _nsec + (d % NsPerSec);
        if (nsec >= NsPerSec)
        {
            dsec++;
            nsec -= NsPerSec;
        }
        else if (nsec < 0)
        {
            dsec--;
            nsec += NsPerSec;
        }
        bool hasMono = _hasMono;
        long mono = _mono;
        long sec = _sec;
        // Go: addSec.
        if (hasMono)
        {
            long wsec = sec - WallToInternal + dsec;
            if (wsec >= 0 && wsec <= MaxPackedWallSec)
            {
                sec += dsec;
                dsec = 0;
            }
            else
            {
                hasMono = false;
                mono = 0;
            }
        }
        if (dsec != 0)
        {
            long sum = sec + dsec;
            if ((sum > sec) == (dsec > 0))
            {
                sec = sum;
            }
            else
            {
                sec = dsec > 0 ? long.MaxValue : -long.MaxValue;
            }
        }
        if (hasMono)
        {
            long te = mono + d;
            if ((d < 0 && te > mono) || (d > 0 && te < mono))
            {
                hasMono = false;
                mono = 0;
            }
            else
            {
                mono = te;
            }
        }
        return new GoTime(sec, (int)nsec, hasMono, mono, _loc, _offset);
    }

    /// <summary>Returns t - u in nanoseconds, saturating, using monotonic readings when both have one.</summary>
    public long Sub(GoTime u)
    {
        if (_hasMono && u._hasMono)
        {
            long dm = _mono - u._mono;
            if (dm < 0 && _mono > u._mono)
            {
                return long.MaxValue;
            }
            if (dm > 0 && _mono < u._mono)
            {
                return long.MinValue;
            }
            return dm;
        }
        long d = ((_sec - u._sec) * NsPerSec) + (_nsec - u._nsec);
        if (u.Add(d).Equal(this))
        {
            return d;
        }
        return Before(u) ? long.MinValue : long.MaxValue;
    }

    /// <summary>Reports whether t is before u.</summary>
    public bool Before(GoTime u)
    {
        if (_hasMono && u._hasMono)
        {
            return _mono < u._mono;
        }
        return _sec < u._sec || (_sec == u._sec && _nsec < u._nsec);
    }

    /// <summary>Reports whether t is after u.</summary>
    public bool After(GoTime u)
    {
        if (_hasMono && u._hasMono)
        {
            return _mono > u._mono;
        }
        return _sec > u._sec || (_sec == u._sec && _nsec > u._nsec);
    }

    /// <summary>Reports whether t and u are the same instant.</summary>
    public bool Equal(GoTime u)
    {
        if (_hasMono && u._hasMono)
        {
            return _mono == u._mono;
        }
        return _sec == u._sec && _nsec == u._nsec;
    }

    /// <summary>Offset in seconds east of UTC at this instant in the time's location.</summary>
    public int ZoneOffset()
    {
        switch (_loc)
        {
            case GoLocationKind.Utc:
                return 0;
            case GoLocationKind.Fixed:
                return _offset;
            default:
                long ticks = Math.Clamp(_sec, 0, (DateTime.MaxValue.Ticks / TimeSpan.TicksPerSecond) - 1) * TimeSpan.TicksPerSecond;
                return (int)TimeZoneInfo.Local.GetUtcOffset(new DateTime(ticks, DateTimeKind.Utc)).TotalSeconds;
        }
    }

    /// <summary>Formats the time of day as "15:04:05" plus a fraction of fracDigits (0 to 9) digits.</summary>
    public string FormatClock(int fracDigits)
    {
        long abs = _sec + ZoneOffset();
        long sod = abs % 86400;
        if (sod < 0)
        {
            sod += 86400;
        }
        var sb = new StringBuilder(20);
        Append2(sb, sod / 3600);
        sb.Append(':');
        Append2(sb, sod % 3600 / 60);
        sb.Append(':');
        Append2(sb, sod % 60);
        if (fracDigits > 0)
        {
            sb.Append('.');
            int v = _nsec;
            for (int i = fracDigits; i < 9; i++)
            {
                v /= 10;
            }
            sb.Append(v.ToString(CultureInfo.InvariantCulture).PadLeft(fracDigits, '0'));
        }
        return sb.ToString();
    }

    /// <summary>Go's Format for the layouts that pkg/timing uses.</summary>
    public string Format(string layout) => layout switch
    {
        "15:04:05.000000000" => FormatClock(9),
        "15:04:05.000000" => FormatClock(6),
        "15:04:05" => FormatClock(0),
        "2006-01-02T15:04:05.999999999Z07:00" => FormatRfc3339Nano(),
        _ => throw new NotSupportedException($"layout {layout} is not supported"),
    };

    /// <summary>Formats as RFC 3339 with trimmed nanoseconds, like Go's time.RFC3339Nano.</summary>
    public string FormatRfc3339Nano()
    {
        int offset = ZoneOffset();
        long abs = _sec + offset;
        long days = Math.DivRem(abs, 86400, out long sod);
        if (sod < 0)
        {
            sod += 86400;
            days--;
        }
        (long y, int m, int d) = CivilFromDays(days - 719162);
        var sb = new StringBuilder(36);
        if (y < 0)
        {
            sb.Append('-');
            y = -y;
        }
        sb.Append(y.ToString(CultureInfo.InvariantCulture).PadLeft(4, '0'));
        sb.Append('-');
        Append2(sb, m);
        sb.Append('-');
        Append2(sb, d);
        sb.Append('T');
        Append2(sb, sod / 3600);
        sb.Append(':');
        Append2(sb, sod % 3600 / 60);
        sb.Append(':');
        Append2(sb, sod % 60);
        if (_nsec != 0)
        {
            string frac = _nsec.ToString(CultureInfo.InvariantCulture).PadLeft(9, '0').TrimEnd('0');
            sb.Append('.').Append(frac);
        }
        if (offset == 0)
        {
            sb.Append('Z');
        }
        else
        {
            int zone = offset / 60;
            if (zone < 0)
            {
                sb.Append('-');
                zone = -zone;
            }
            else
            {
                sb.Append('+');
            }
            Append2(sb, zone / 60);
            sb.Append(':');
            Append2(sb, zone % 60);
        }
        return sb.ToString();
    }

    /// <summary>The UTC instant t, without a monotonic reading.</summary>
    public static GoTime FromDateTimeOffset(DateTimeOffset t)
    {
        long ticks = t.UtcTicks;
        return new GoTime(ticks / TimeSpan.TicksPerSecond, (int)(ticks % TimeSpan.TicksPerSecond * 100), false, 0, GoLocationKind.Utc, 0);
    }

    /// <summary>
    /// Go's Time.String: "2006-01-02 15:04:05.999999999 -0700 MST", plus
    /// " m=+1.000000001" with a monotonic reading. The zone name is "UTC" at
    /// offset zero; elsewhere the port has no abbreviations and prints the
    /// numeric form Go uses for unnamed zones ("-07" or "-0730").
    /// </summary>
    public string GoString()
    {
        int offset = ZoneOffset();
        long days = Math.DivRem(_sec + offset, 86400, out long sod);
        if (sod < 0)
        {
            sod += 86400;
            days--;
        }
        (long y, int m, int d) = CivilFromDays(days - 719162);
        var sb = new StringBuilder(64);
        if (y < 0)
        {
            sb.Append('-');
            y = -y;
        }
        sb.Append(y.ToString(CultureInfo.InvariantCulture).PadLeft(4, '0')).Append('-');
        Append2(sb, m);
        sb.Append('-');
        Append2(sb, d);
        sb.Append(' ');
        Append2(sb, sod / 3600);
        sb.Append(':');
        Append2(sb, sod % 3600 / 60);
        sb.Append(':');
        Append2(sb, sod % 60);
        if (_nsec != 0)
        {
            sb.Append('.').Append(_nsec.ToString(CultureInfo.InvariantCulture).PadLeft(9, '0').TrimEnd('0'));
        }
        int zone = offset / 60;
        char sign = zone < 0 ? '-' : '+';
        zone = Math.Abs(zone);
        sb.Append(' ').Append(sign);
        Append2(sb, zone / 60);
        Append2(sb, zone % 60);
        if (offset == 0)
        {
            sb.Append(" UTC");
        }
        else
        {
            sb.Append(' ').Append(sign);
            Append2(sb, zone / 60);
            if (zone % 60 != 0)
            {
                Append2(sb, zone % 60);
            }
        }
        if (_hasMono)
        {
            long mono = _mono;
            sb.Append(" m=").Append(mono < 0 ? '-' : '+');
            ulong am = mono < 0 ? (ulong)-mono : (ulong)mono;
            sb.Append((am / 1_000_000_000).ToString(CultureInfo.InvariantCulture)).Append('.')
                .Append((am % 1_000_000_000).ToString("D9", CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }

    /// <summary>The year in the time's location.</summary>
    public long Year()
    {
        long days = Math.DivRem(_sec + ZoneOffset(), 86400, out long sod);
        if (sod < 0)
        {
            days--;
        }
        return CivilFromDays(days - 719162).Year;
    }

    /// <summary>
    /// Go's Time.MarshalJSON: a quoted RFC 3339 string. Throws for years
    /// outside [0, 9999] with Go's message.
    /// </summary>
    public string MarshalJson()
    {
        long y = Year();
        if (y < 0 || y >= 10000)
        {
            throw new InvalidOperationException("Time.MarshalJSON: year outside of range [0,9999]");
        }
        return "\"" + FormatRfc3339Nano() + "\"";
    }

    /// <summary>
    /// Parses an RFC 3339 timestamp as Go's Time.UnmarshalJSON does. A "Z"
    /// suffix gives UTC; an offset that matches the local zone gives Local;
    /// any other offset gives a fixed zone.
    /// </summary>
    public static bool TryParseRfc3339(ReadOnlySpan<char> s, out GoTime t)
    {
        t = default;
        // 2006-01-02T15:04:05
        if (s.Length < 20 || s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != 't') || s[13] != ':' || s[16] != ':')
        {
            return false;
        }
        if (!Digits(s[..4], out long year) || !Digits(s[5..7], out long month) || !Digits(s[8..10], out long day) ||
            !Digits(s[11..13], out long hour) || !Digits(s[14..16], out long min) || !Digits(s[17..19], out long sec))
        {
            return false;
        }
        if (month < 1 || month > 12 || day < 1 || day > DaysIn(year, (int)month) || hour > 23 || min > 59 || sec > 59)
        {
            return false;
        }
        s = s[19..];
        long nsec = 0;
        if (s.Length > 0 && (s[0] == '.' || s[0] == ','))
        {
            int n = 1;
            while (n < s.Length && char.IsAsciiDigit(s[n]))
            {
                n++;
            }
            if (n == 1)
            {
                return false;
            }
            long scale = NsPerSec;
            for (int i = 1; i < n; i++)
            {
                scale /= 10;
                nsec += (s[i] - '0') * scale;
            }
            s = s[n..];
        }
        int offset;
        bool utc;
        if (s.Length == 1 && (s[0] == 'Z' || s[0] == 'z'))
        {
            offset = 0;
            utc = true;
        }
        else if (s.Length == 6 && (s[0] == '+' || s[0] == '-') && s[3] == ':' && Digits(s[1..3], out long oh) && Digits(s[4..6], out long om))
        {
            if (oh > 23 || om > 59)
            {
                return false;
            }
            offset = (int)((oh * 3600) + (om * 60));
            if (s[0] == '-')
            {
                offset = -offset;
            }
            utc = false;
        }
        else
        {
            return false;
        }
        long days = DaysFromCivil(year, (int)month, (int)day) + 719162;
        long abs = (days * 86400) + (hour * 3600) + (min * 60) + sec - offset;
        var u = new GoTime(abs, (int)nsec, false, 0, GoLocationKind.Utc, 0);
        if (utc)
        {
            t = u;
        }
        else if (u.Local().ZoneOffset() == offset)
        {
            t = u.Local();
        }
        else
        {
            t = u.InFixedZone(offset);
        }
        return true;
    }

    private static bool Digits(ReadOnlySpan<char> s, out long v)
    {
        v = 0;
        foreach (char c in s)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
            v = (v * 10) + (c - '0');
        }
        return true;
    }

    private static int DaysIn(long year, int month)
    {
        if (month == 2)
        {
            return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) ? 29 : 28;
        }
        return month is 4 or 6 or 9 or 11 ? 30 : 31;
    }

    // Days since 1970-01-01 to a proleptic Gregorian date (H. Hinnant).
    private static long DaysFromCivil(long y, int m, int d)
    {
        y -= m <= 2 ? 1 : 0;
        long era = (y >= 0 ? y : y - 399) / 400;
        long yoe = y - (era * 400);
        long doy = ((153 * (m + (m > 2 ? -3 : 9))) + 2) / 5 + d - 1;
        long doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy;
        return (era * 146097) + doe - 719468;
    }

    private static (long Year, int Month, int Day) CivilFromDays(long z)
    {
        z += 719468;
        long era = (z >= 0 ? z : z - 146096) / 146097;
        long doe = z - (era * 146097);
        long yoe = (doe - (doe / 1460) + (doe / 36524) - (doe / 146096)) / 365;
        long y = yoe + (era * 400);
        long doy = doe - ((365 * yoe) + (yoe / 4) - (yoe / 100));
        long mp = ((5 * doy) + 2) / 153;
        int d = (int)(doy - (((153 * mp) + 2) / 5) + 1);
        int m = (int)(mp < 10 ? mp + 3 : mp - 9);
        return (m <= 2 ? y + 1 : y, m, d);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void Append2(StringBuilder sb, long v)
    {
        sb.Append((char)('0' + (v / 10)));
        sb.Append((char)('0' + (v % 10)));
    }

    /// <summary>RFC 3339 with nanoseconds. Go's String also prints the zone name and monotonic reading.</summary>
    public override string ToString() => FormatRfc3339Nano();

    /// <summary>Go's == on Time values: same instant, monotonic reading, and location.</summary>
    public bool Equals(GoTime other) =>
        _sec == other._sec && _nsec == other._nsec && _hasMono == other._hasMono && _mono == other._mono &&
        _loc == other._loc && _offset == other._offset;

    public override bool Equals(object? obj) => obj is GoTime t && Equals(t);

    public override int GetHashCode() => HashCode.Combine(_sec, _nsec, _mono);

    public static bool operator ==(GoTime a, GoTime b) => a.Equals(b);

    public static bool operator !=(GoTime a, GoTime b) => !a.Equals(b);
}
