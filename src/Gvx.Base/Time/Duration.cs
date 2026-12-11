// Port of the Go standard library type time.Duration (arithmetic and String).
//
// Go durations count nanoseconds in an int64. System.TimeSpan counts 100 ns
// ticks, so it cannot hold every Go duration. Ported code that stores or
// compares durations uses this type to keep Go precision and wraparound.

using System.Runtime.CompilerServices;

namespace Gvx.Time;

/// <summary>A signed count of nanoseconds with Go time.Duration semantics.</summary>
public readonly struct Duration : IEquatable<Duration>, IComparable<Duration>
{
    public const long NanosecondNs = 1;
    public const long MicrosecondNs = 1000 * NanosecondNs;
    public const long MillisecondNs = 1000 * MicrosecondNs;
    public const long SecondNs = 1000 * MillisecondNs;
    public const long MinuteNs = 60 * SecondNs;
    public const long HourNs = 60 * MinuteNs;

    public static Duration Zero => default;
    public static Duration Nanosecond => new(NanosecondNs);
    public static Duration Microsecond => new(MicrosecondNs);
    public static Duration Millisecond => new(MillisecondNs);
    public static Duration Second => new(SecondNs);
    public static Duration Minute => new(MinuteNs);
    public static Duration Hour => new(HourNs);
    public static Duration MaxValue => new(long.MaxValue);
    public static Duration MinValue => new(long.MinValue);

    private readonly long _ns;

    public Duration(long nanoseconds) => _ns = nanoseconds;

    /// <summary>The duration as an integer nanosecond count.</summary>
    public long Nanoseconds() => _ns;

    /// <summary>The duration as an integer millisecond count (truncated toward zero).</summary>
    public long Milliseconds() => _ns / MillisecondNs;

    /// <summary>The duration as an integer microsecond count (truncated toward zero).</summary>
    public long Microseconds() => _ns / MicrosecondNs;

    /// <summary>The duration as floating-point seconds.</summary>
    public double Seconds()
    {
        long sec = _ns / SecondNs;
        long nsec = _ns % SecondNs;
        return sec + nsec / 1e9;
    }

    /// <summary>Converts to a TimeSpan, truncating to 100 ns ticks.</summary>
    public TimeSpan ToTimeSpan() => TimeSpan.FromTicks(_ns / 100);

    public static Duration FromTimeSpan(TimeSpan t) => new(t.Ticks * 100);

    public static Duration FromMilliseconds(long ms) => new(ms * MillisecondNs);

    public static Duration FromSeconds(long s) => new(s * SecondNs);

    public static Duration operator +(Duration a, Duration b) => new(a._ns + b._ns);

    public static Duration operator -(Duration a, Duration b) => new(a._ns - b._ns);

    public static Duration operator -(Duration a) => new(-a._ns);

    public static Duration operator *(Duration a, long b) => new(a._ns * b);

    public static Duration operator *(long a, Duration b) => new(a * b._ns);

    public static Duration operator /(Duration a, long b) => new(a._ns / b);

    public static bool operator ==(Duration a, Duration b) => a._ns == b._ns;

    public static bool operator !=(Duration a, Duration b) => a._ns != b._ns;

    public static bool operator <(Duration a, Duration b) => a._ns < b._ns;

    public static bool operator >(Duration a, Duration b) => a._ns > b._ns;

    public static bool operator <=(Duration a, Duration b) => a._ns <= b._ns;

    public static bool operator >=(Duration a, Duration b) => a._ns >= b._ns;

    public bool Equals(Duration other) => _ns == other._ns;

    public override bool Equals(object? obj) => obj is Duration d && d._ns == _ns;

    public override int GetHashCode() => _ns.GetHashCode();

    public int CompareTo(Duration other) => _ns.CompareTo(other._ns);

    /// <summary>Formats like Go: "72h3m0.5s", "1.5ms", "0s".</summary>
    public override string ToString()
    {
        Span<char> buf = stackalloc char[32];
        int w = Format(buf);
        return new string(buf[w..]);
    }

    /// <summary>Port of time.Duration.format; writes right-aligned into buf and returns the start index.</summary>
    private int Format(Span<char> buf)
    {
        int w = buf.Length;
        ulong u = (ulong)_ns;
        bool neg = _ns < 0;
        if (neg)
        {
            u = 0 - u;
        }
        if (u < SecondNs)
        {
            // Smaller units, like 1.2ms.
            int prec;
            w--;
            buf[w] = 's';
            w--;
            switch (u)
            {
                case 0:
                    buf[w] = '0';
                    return w;
                case < MicrosecondNs:
                    prec = 0;
                    buf[w] = 'n';
                    break;
                case < MillisecondNs:
                    prec = 3;
                    // Go writes U+00B5 as two UTF-8 bytes; one UTF-16 char here.
                    buf[w] = 'µ';
                    break;
                default:
                    prec = 6;
                    buf[w] = 'm';
                    break;
            }
            w = FmtFrac(buf[..w], ref u, prec);
            w = FmtInt(buf[..w], u);
        }
        else
        {
            w--;
            buf[w] = 's';
            w = FmtFrac(buf[..w], ref u, 9);
            w = FmtInt(buf[..w], u % 60);
            u /= 60;
            if (u > 0)
            {
                w--;
                buf[w] = 'm';
                w = FmtInt(buf[..w], u % 60);
                u /= 60;
                if (u > 0)
                {
                    w--;
                    buf[w] = 'h';
                    w = FmtInt(buf[..w], u);
                }
            }
        }
        if (neg)
        {
            w--;
            buf[w] = '-';
        }
        return w;
    }

    private static int FmtFrac(Span<char> buf, ref ulong v, int prec)
    {
        int w = buf.Length;
        bool print = false;
        for (int i = 0; i < prec; i++)
        {
            ulong digit = v % 10;
            print = print || digit != 0;
            if (print)
            {
                w--;
                buf[w] = (char)(digit + '0');
            }
            v /= 10;
        }
        if (print)
        {
            w--;
            buf[w] = '.';
        }
        return w;
    }

    private static int FmtInt(Span<char> buf, ulong v)
    {
        int w = buf.Length;
        if (v == 0)
        {
            w--;
            buf[w] = '0';
            return w;
        }
        while (v > 0)
        {
            w--;
            buf[w] = (char)(v % 10 + '0');
            v /= 10;
        }
        return w;
    }
}
