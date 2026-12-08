// Port of pkg/sentry/ktime/ktime.go (everything but Time) and context.go.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sync;

namespace Gvx.Sentry.Ktime;

/// <summary>An abstract time source (Go: ktime.Clock).</summary>
public interface IClock
{
    /// <summary>Returns the current time according to the clock.</summary>
    Time Now();

    /// <summary>Returns a stopped Timer driven by this clock that notifies listener.</summary>
    ITimer NewTimer(IListener listener);
}

/// <summary>An optionally periodic timer with Linux interval timer semantics (Go: ktime.Timer).</summary>
public interface ITimer
{
    /// <summary>Releases the timer. Only Pause and Resume may be called afterward.</summary>
    void Destroy();

    /// <summary>Stops expirations until Resume. Used for checkpointing.</summary>
    void Pause();

    /// <summary>Ends the effect of Pause.</summary>
    void Resume();

    /// <summary>Returns the timer's time source.</summary>
    IClock Clock();

    /// <summary>Returns the current setting and the time at which it was sampled.</summary>
    (Time Now, Setting Setting) Get();

    /// <summary>
    /// Replaces the setting, calls f if it is not null, and returns the old
    /// setting and the time at which it was sampled.
    /// </summary>
    (Time Now, Setting Old) Set(Setting s, Action? f);
}

/// <summary>Receives expirations from a Timer (Go: ktime.Listener).</summary>
public interface IListener
{
    /// <summary>Called with the number of expirations, which is positive.</summary>
    void NotifyTimer(ulong exp);
}

/// <summary>User-controlled Timer properties (Go: ktime.Setting).</summary>
public struct Setting : IEquatable<Setting>
{
    /// <summary>Whether the timer is running.</summary>
    public bool Enabled;

    /// <summary>The time of the next expiration.</summary>
    public Time Next;

    /// <summary>Nanoseconds between expirations; zero for a one-shot timer. Invariant: Period >= 0.</summary>
    public long Period;

    /// <summary>
    /// Returns the setting after the clock reads now, and the number of
    /// expirations that happened. now may go backward between calls.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly (Setting Setting, ulong Exp) At(Time now)
    {
        Setting s = this;
        if (!s.Enabled || s.Next.After(now))
        {
            return (s, 0);
        }
        if (s.Period == 0)
        {
            s.Enabled = false;
            return (s, 1);
        }
        ulong exp = 1 + (ulong)now.Sub(s.Next) / (ulong)s.Period;
        s.Next = s.Next.Add((long)((ulong)s.Period * exp));
        return (s, exp);
    }

    public readonly bool Equals(Setting other) =>
        Enabled == other.Enabled && Next == other.Next && Period == other.Period;

    public override readonly bool Equals(object? obj) => obj is Setting s && Equals(s);

    public override readonly int GetHashCode() => HashCode.Combine(Enabled, Next, Period);

    /// <summary>Formats like Go's %+v.</summary>
    public override readonly string ToString() => $"{{Enabled:{(Enabled ? "true" : "false")} Next:{Next} Period:{Ktime.DurationString(Period)}}}";

    public static bool operator ==(Setting a, Setting b) => a.Equals(b);

    public static bool operator !=(Setting a, Setting b) => !a.Equals(b);
}

/// <summary>A Listener that signals a notification (Go: ktime.ChannelNotifier).</summary>
public sealed class ChannelNotifier(Notification ch) : IListener
{
    /// <summary>The signalled notification.</summary>
    public Notification Channel => ch;

    /// <summary>Signals the notification without blocking.</summary>
    public void NotifyTimer(ulong exp) => ch.Notify();
}

/// <summary>Context.Value keys of the ktime package (Go: ktime.contextID).</summary>
public enum ContextID : long
{
    /// <summary>The key for the realtime <see cref="IClock"/>.</summary>
    CtxRealtimeClock = 0,
}

/// <summary>Package-level members of pkg/sentry/ktime.</summary>
public static class Ktime
{
    /// <summary>The smallest duration (Go: MinDuration).</summary>
    public const long MinDuration = long.MinValue;

    /// <summary>The largest duration (Go: MaxDuration).</summary>
    public const long MaxDuration = long.MaxValue;

    /// <summary>The Context.Value key for the realtime clock.</summary>
    public const ContextID CtxRealtimeClock = ContextID.CtxRealtimeClock;

    /// <summary>A SampledClock underwent a discontinuous change (Go: ClockEventSet).</summary>
    public const Waiter.EventMask ClockEventSet = (Waiter.EventMask)1;

    /// <summary>A SampledClock's rate rose sharply (Go: ClockEventRateIncrease).</summary>
    public const Waiter.EventMask ClockEventRateIncrease = (Waiter.EventMask)2;

    // Boxed once so that lookups do not allocate.
    private static readonly object s_ctxRealtimeClockKey = CtxRealtimeClock;

    /// <summary>Returns the instant ns nanoseconds after the zero time.</summary>
    public static Time FromNanoseconds(long ns) => Time.FromNanoseconds(ns);

    /// <summary>Returns the instant s seconds after the zero time, saturating at MaxTime.</summary>
    public static Time FromSeconds(long s)
    {
        if (s > long.MaxValue / 1_000_000_000L)
        {
            return Time.MaxTime;
        }
        return Time.FromNanoseconds(s * 1_000_000_000L);
    }

    /// <summary>Converts Unix seconds and nanoseconds to Time, saturating at MaxTime.</summary>
    public static Time FromUnix(long s, long ns)
    {
        if (s > long.MaxValue / 1_000_000_000L)
        {
            return Time.MaxTime;
        }
        long t = s * 1_000_000_000L;
        if (t > long.MaxValue - ns)
        {
            return Time.MaxTime;
        }
        return Time.FromNanoseconds(t + ns);
    }

    /// <summary>Converts a Linux timespec to Time.</summary>
    public static Time FromTimespec(Timespec ts) => Time.FromNanoseconds(ts.ToNsecCapped());

    /// <summary>Converts a Linux timeval to Time.</summary>
    public static Time FromTimeval(Timeval tv) => Time.FromNanoseconds(tv.ToNsecCapped());

    /// <summary>Converts a relative (value, interval) pair to a Setting using c.Now().</summary>
    public static Errno SettingFromSpec(long value, long interval, IClock c, out Setting s) =>
        SettingFromSpecAt(value, interval, c.Now(), out s);

    /// <summary>Converts a (value, interval) pair relative to now to a Setting.</summary>
    public static Errno SettingFromSpecAt(long value, long interval, Time now, out Setting s)
    {
        if (value < 0)
        {
            s = default;
            return Errno.EINVAL;
        }
        if (value == 0)
        {
            s = new Setting { Period = interval };
            return Errno.NOERRNO;
        }
        s = new Setting { Enabled = true, Next = now.Add(value), Period = interval };
        return Errno.NOERRNO;
    }

    /// <summary>Converts an absolute (value, interval) pair to a Setting.</summary>
    public static Errno SettingFromAbsSpec(Time value, long interval, out Setting s)
    {
        if (value.Before(Time.ZeroTime))
        {
            s = default;
            return Errno.EINVAL;
        }
        if (value.IsZero())
        {
            s = new Setting { Period = interval };
            return Errno.NOERRNO;
        }
        s = new Setting { Enabled = true, Next = value, Period = interval };
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Converts a Linux itimerspec to a Setting. If abs, its.Value is absolute;
    /// otherwise it is relative to c.Now().
    /// </summary>
    public static Errno SettingFromItimerspec(Itimerspec its, bool abs, IClock c, out Setting s)
    {
        if (abs)
        {
            return SettingFromAbsSpec(FromTimespec(its.Value), its.Interval.ToDuration(), out s);
        }
        return SettingFromSpec(its.Value.ToDuration(), its.Interval.ToDuration(), c, out s);
    }

    /// <summary>Converts a Setting to a (relative value, interval) pair as Linux syscalls return.</summary>
    public static (long Value, long Period) SpecFromSetting(Time now, Setting s)
    {
        if (!s.Enabled)
        {
            return (0, s.Period);
        }
        return (s.Next.Sub(now), s.Period);
    }

    /// <summary>Converts a Setting to a Linux itimerspec.</summary>
    public static Itimerspec ItimerspecFromSetting(Time now, Setting s)
    {
        (long val, long iv) = SpecFromSetting(now, s);
        return new Itimerspec
        {
            Interval = Linux.DurationToTimespec(iv),
            Value = Linux.DurationToTimespec(val),
        };
    }

    /// <summary>Returns a Listener that signals ch, and ch (Go: NewChannelNotifier).</summary>
    public static IListener NewChannelNotifier(out Notification ch)
    {
        ch = new Notification();
        return new ChannelNotifier(ch);
    }

    /// <summary>
    /// Returns the realtime clock of ctx, or null. Throws
    /// <see cref="InvalidCastException"/> where Go's type assertion panics.
    /// </summary>
    public static IClock? RealtimeClockFromContext(IContext ctx)
    {
        object? v = ctx.Value(s_ctxRealtimeClockKey);
        return v is null ? null : (IClock)v;
    }

    /// <summary>Returns the current realtime of ctx. Throws if ctx has no realtime clock.</summary>
    public static Time NowFromContext(IContext ctx)
    {
        IClock? clk = RealtimeClockFromContext(ctx);
        if (clk is not null)
        {
            return clk.Now();
        }
        throw new InvalidOperationException("encountered context without RealtimeClock");
    }

    /// <summary>Go's time.Duration.String.</summary>
    internal static string DurationString(long ns) => new Gvx.Time.Duration(ns).ToString();
}
