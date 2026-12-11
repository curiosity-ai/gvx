// Port of pkg/abi/linux/time.go (methods). Go time.Duration maps to long nanoseconds.

namespace Gvx.Abi;

public static partial class Linux
{
    /// <summary>The largest number of seconds that fits in an int64 nanosecond count.</summary>
    internal const long MaxSecInDuration = long.MaxValue / 1_000_000_000L;

    /// <summary>Converts nanoseconds to a TimeT, truncating toward zero.</summary>
    public static TimeT NsecToTimeT(long nsec) => new(nsec / 1_000_000_000L);

    /// <summary>Converts nanoseconds to a Timespec.</summary>
    public static Timespec NsecToTimespec(long nsec) => new() { Sec = nsec / 1_000_000_000L, Nsec = nsec % 1_000_000_000L };

    /// <summary>Converts a duration in nanoseconds to a Timespec.</summary>
    public static Timespec DurationToTimespec(long durationNs) => NsecToTimespec(durationNs);

    /// <summary>Converts nanoseconds to a Timeval, rounding up to the microsecond.</summary>
    public static Timeval NsecToTimeval(long nsec)
    {
        nsec += 999;
        return new Timeval { Sec = nsec / 1_000_000_000L, Usec = nsec % 1_000_000_000L / 1000 };
    }

    /// <summary>Converts a duration in nanoseconds to a Timeval.</summary>
    public static Timeval DurationToTimeval(long durationNs) => NsecToTimeval(durationNs);

    /// <summary>Converts a duration in nanoseconds to clock ticks.</summary>
    public static ClockT ClockTFromDuration(long durationNs) => new(durationNs / ClockTick);

    /// <summary>Converts nanoseconds to a StatxTimestamp.</summary>
    public static StatxTimestamp NsecToStatxTimestamp(long nsec) =>
        new() { Sec = nsec / 1_000_000_000L, Nsec = (uint)(nsec % 1_000_000_000L) };
}

public partial struct Timespec
{
    /// <summary>Returns the seconds and nanoseconds.</summary>
    public readonly (long Sec, long Nsec) Unix() => (Sec, Nsec);

    /// <summary>Returns the time in nanoseconds. Wraps on overflow, as Go does.</summary>
    public readonly long ToNsec() => Sec * 1_000_000_000L + Nsec;

    /// <summary>Returns the time in nanoseconds, capped at long.MaxValue.</summary>
    public readonly long ToNsecCapped() => Sec > Linux.MaxSecInDuration ? long.MaxValue : ToNsec();

    /// <summary>Returns the duration in nanoseconds, capped at long.MaxValue.</summary>
    public readonly long ToDuration() => ToNsecCapped();

    /// <summary>Reports whether the timespec is valid for use with Linux.</summary>
    public readonly bool Valid() => !(Sec < 0 || Nsec < 0 || Nsec >= 1_000_000_000L);
}

public partial struct Timeval
{
    /// <summary>Returns the time in nanoseconds, capped at long.MaxValue.</summary>
    public readonly long ToNsecCapped() =>
        Sec > Linux.MaxSecInDuration ? long.MaxValue : Sec * 1_000_000_000L + Usec * 1000;

    /// <summary>Returns the duration in nanoseconds, capped at long.MaxValue.</summary>
    public readonly long ToDuration() => ToNsecCapped();
}

public partial struct Itimerspec
{
    /// <summary>Reports whether both parts are valid.</summary>
    public readonly bool Valid() => Interval.Valid() && Value.Valid();
}

public partial struct StatxTimestamp
{
    /// <summary>Returns the time in nanoseconds. Wraps on overflow, as Go does.</summary>
    public readonly long ToNsec() => Sec * 1_000_000_000L + Nsec;

    /// <summary>Returns the time in nanoseconds, capped at long.MaxValue.</summary>
    public readonly long ToNsecCapped() => Sec > Linux.MaxSecInDuration ? long.MaxValue : ToNsec();
}
