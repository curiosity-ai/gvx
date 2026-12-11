// The clock and timer seam of the wireguard port. wireguard-go calls
// time.Now, time.Since, and time.AfterFunc directly; the port routes them
// through IClock so tests replay timer transitions on a fake clock.

using System.Diagnostics;

namespace Gvx.Wireguard;

/// <summary>A timer made by IClock.AfterFunc (time.Timer).</summary>
public interface IClockTimer
{
    /// <summary>Rearms the timer to fire after d nanoseconds (Reset).</summary>
    void Reset(long d);

    /// <summary>Disarms the timer (Stop).</summary>
    void Stop();
}

/// <summary>Time sources and timers for a device.</summary>
public interface IClock
{
    /// <summary>A monotonic reading in nanoseconds (time.Now for comparisons).</summary>
    long Now();

    /// <summary>The wall time in Unix nanoseconds (time.Now().UnixNano()).</summary>
    long WallUnixNanos();

    /// <summary>Makes a stopped timer that calls f on another thread when it fires.</summary>
    IClockTimer NewTimer(Action f);

    /// <summary>Returns a uniform random number in [0, n) for timer jitter (fastrandn).</summary>
    uint Jitter(uint n);
}

/// <summary>The host clock: Stopwatch readings, the system wall clock, and System.Threading.Timer.</summary>
public sealed class SystemClock : IClock
{
    /// <summary>The shared instance.</summary>
    public static readonly SystemClock Instance = new();

    private static readonly long Base = Stopwatch.GetTimestamp();

    /// <inheritdoc/>
    public long Now() => (long)((Stopwatch.GetTimestamp() - Base) * (1e9 / Stopwatch.Frequency)) + (1L << 40);

    /// <inheritdoc/>
    public long WallUnixNanos() => (DateTime.UtcNow.Ticks - DateTime.UnixEpoch.Ticks) * 100;

    /// <inheritdoc/>
    public IClockTimer NewTimer(Action f) => new SysTimer(f);

    /// <inheritdoc/>
    public uint Jitter(uint n) => (uint)Random.Shared.NextInt64(n);

    private sealed class SysTimer(Action f) : IClockTimer
    {
        private readonly Timer _t = new(static s => ((Action)s!)(), f, Timeout.Infinite, Timeout.Infinite);

        public void Reset(long d)
        {
            long ms = Math.Max(0, (d + 999_999) / 1_000_000);
            _t.Change(Math.Min(ms, 0xFFFFFFFEL), Timeout.Infinite);
        }

        public void Stop() => _t.Change(Timeout.Infinite, Timeout.Infinite);
    }
}

/// <summary>Time helpers over monotonic nanosecond readings.</summary>
public static class WgTime
{
    /// <summary>The zero time.Time, before every reading.</summary>
    public const long Zero = long.MinValue;

    /// <summary>time.Since(t), with Go's saturation for the zero time.</summary>
    public static long Since(IClock c, long t) => t == Zero ? long.MaxValue : c.Now() - t;
}
