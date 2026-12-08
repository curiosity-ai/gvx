// Port of pkg/sentry/ktime/ktime.go (Time).
//
// Go time.Duration values are long nanoseconds. Arithmetic wraps where Go
// wraps and saturates where Go saturates.

using System.Globalization;
using System.Runtime.CompilerServices;
using Gvx.Abi;

namespace Gvx.Sentry.Ktime;

/// <summary>
/// An instant with nanosecond precision in some Clock's domain (Go: ktime.Time).
/// </summary>
public readonly struct Time : IEquatable<Time>
{
    private readonly long _ns;

    private Time(long ns) => _ns = ns;

    /// <summary>The lowest representable instant (Go: MinTime).</summary>
    public static Time MinTime => new(long.MinValue);

    /// <summary>The highest representable instant (Go: MaxTime).</summary>
    public static Time MaxTime => new(long.MaxValue);

    /// <summary>The zero instant of an unspecified Clock (Go: ZeroTime).</summary>
    public static Time ZeroTime => default;

    /// <summary>Returns the instant ns nanoseconds after the zero time (Go: FromNanoseconds).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Time FromNanoseconds(long ns) => new(ns);

    /// <summary>Nanoseconds since the zero time.</summary>
    public long Nanoseconds() => _ns;

    /// <summary>Microseconds since the zero time, truncated toward zero.</summary>
    public long Microseconds() => _ns / 1000;

    /// <summary>Seconds since the zero time, truncated toward zero.</summary>
    public long Seconds() => _ns / 1_000_000_000L;

    /// <summary>Converts to a Linux timespec.</summary>
    public Timespec Timespec() => Linux.NsecToTimespec(_ns);

    /// <summary>Returns (s, ns) such that s*1e9 + ns equals the time.</summary>
    public (long Sec, long Nsec) Unix() => (_ns / 1_000_000_000L, _ns % 1_000_000_000L);

    /// <summary>Converts to a Linux time_t.</summary>
    public TimeT TimeT() => Linux.NsecToTimeT(_ns);

    /// <summary>Converts to a Linux timeval.</summary>
    public Timeval Timeval() => Linux.NsecToTimeval(_ns);

    /// <summary>Converts to a Linux statx_timestamp.</summary>
    public StatxTimestamp StatxTimestamp() => Linux.NsecToStatxTimestamp(_ns);

    /// <summary>Adds d nanoseconds, saturating at MinTime and MaxTime.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Time Add(long d)
    {
        long ns = _ns;
        if (ns > 0 && d > long.MaxValue - ns)
        {
            return MaxTime;
        }
        if (ns < 0 && d < long.MinValue - ns)
        {
            return MinTime;
        }
        return new Time(ns + d);
    }

    /// <summary>Adds the duration u.Nanoseconds() to t.</summary>
    public Time AddTime(Time u) => Add(u._ns);

    /// <summary>Reports whether the two instants are the same.</summary>
    public bool Equal(Time u) => _ns == u._ns;

    /// <summary>Reports whether t is before u.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Before(Time u) => _ns < u._ns;

    /// <summary>Reports whether t is after u.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool After(Time u) => _ns > u._ns;

    /// <summary>Returns t - u in nanoseconds, saturating at the long range.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public long Sub(Time u)
    {
        long dur = _ns - u._ns;
        if (u.Add(dur)._ns == _ns)
        {
            return dur;
        }
        return _ns < u._ns ? long.MinValue : long.MaxValue;
    }

    /// <summary>Reports whether t is MinTime.</summary>
    public bool IsMin() => _ns == long.MinValue;

    /// <summary>Reports whether t is the zero instant.</summary>
    public bool IsZero() => _ns == 0;

    /// <summary>Returns the nanosecond count followed by "ns".</summary>
    public override string ToString() => _ns.ToString(CultureInfo.InvariantCulture) + "ns";

    public bool Equals(Time other) => _ns == other._ns;

    public override bool Equals(object? obj) => obj is Time t && t._ns == _ns;

    public override int GetHashCode() => _ns.GetHashCode();

    public static bool operator ==(Time a, Time b) => a._ns == b._ns;

    public static bool operator !=(Time a, Time b) => a._ns != b._ns;
}
