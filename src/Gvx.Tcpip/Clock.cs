// Port of MonotonicTime, Clock, and Timer (pkg/tcpip/tcpip.go), the standard
// clocks (stdclock.go, stdclock_xplat.go), and Job (timer.go).

using System.Diagnostics;
using System.Globalization;
using System.Threading;
using Gvx.Time;

namespace Gvx.Tcpip;

/// <summary>A monotonic clock reading in nanoseconds (tcpip.MonotonicTime).</summary>
public readonly struct MonotonicTime : IEquatable<MonotonicTime>, IComparable<MonotonicTime>
{
    internal readonly long _nanoseconds;

    internal MonotonicTime(long nanoseconds) => _nanoseconds = nanoseconds;

    /// <summary>A reading from a raw nanosecond count. Go keeps the field private; netstack clocks and tests use this.</summary>
    public static MonotonicTime FromNanoseconds(long ns) => new(ns);

    /// <summary>The reading as far in the future as possible.</summary>
    public static MonotonicTime MonotonicTimeInfinite() => new(long.MaxValue);

    /// <summary>Reports whether mt is before u.</summary>
    public bool Before(MonotonicTime u) => _nanoseconds < u._nanoseconds;

    /// <summary>Reports whether mt is after u.</summary>
    public bool After(MonotonicTime u) => _nanoseconds > u._nanoseconds;

    /// <summary>The reading mt+d, saturating at the int64 range as Go's time.Time.Sub does.</summary>
    public MonotonicTime Add(Duration d) => new(SaturatingAdd(_nanoseconds, d.Nanoseconds()));

    /// <summary>The duration mt-u, saturating at the Duration range.</summary>
    public Duration Sub(MonotonicTime u) => new(Clamp((Int128)_nanoseconds - u._nanoseconds));

    /// <summary>The reading in milliseconds.</summary>
    public long Milliseconds() => _nanoseconds / 1_000_000;

    /// <summary>The raw nanosecond count.</summary>
    public long Nanoseconds => _nanoseconds;

    private static long SaturatingAdd(long a, long b) => Clamp((Int128)a + b);

    private static long Clamp(Int128 r)
    {
        if (r > long.MaxValue)
        {
            return long.MaxValue;
        }
        if (r < long.MinValue)
        {
            return long.MinValue;
        }
        return (long)r;
    }

    public override string ToString() => _nanoseconds.ToString(CultureInfo.InvariantCulture);

    public bool Equals(MonotonicTime other) => _nanoseconds == other._nanoseconds;

    public override bool Equals(object? obj) => obj is MonotonicTime m && Equals(m);

    public override int GetHashCode() => _nanoseconds.GetHashCode();

    public int CompareTo(MonotonicTime other) => _nanoseconds.CompareTo(other._nanoseconds);

    public static bool operator ==(MonotonicTime a, MonotonicTime b) => a._nanoseconds == b._nanoseconds;

    public static bool operator !=(MonotonicTime a, MonotonicTime b) => a._nanoseconds != b._nanoseconds;
}

/// <summary>Provides the current time and schedules work (tcpip.Clock).</summary>
public interface IClock
{
    /// <summary>The current wall clock time (UTC).</summary>
    DateTime Now();

    /// <summary>The current monotonic reading.</summary>
    MonotonicTime NowMonotonic();

    /// <summary>Runs f on another thread after d elapses. The returned timer cancels the call.</summary>
    ITimer AfterFunc(Duration d, Action f);
}

/// <summary>A single scheduled event created by IClock.AfterFunc (tcpip.Timer).</summary>
public interface ITimer
{
    /// <summary>Prevents the timer from firing. Returns false if it already fired or was stopped.</summary>
    bool Stop();

    /// <summary>Changes the timer to expire after d. Call only on stopped or expired timers.</summary>
    void Reset(Duration d);
}

/// <summary>A clock backed by the host wall clock and Stopwatch (NewStdClock and NewHostClock).</summary>
public sealed class StdClock : IClock
{
    internal readonly long _baseTicks = Stopwatch.GetTimestamp();
    internal readonly MonotonicTime _monotonicOffset;

    private StdClock(MonotonicTime offset) => _monotonicOffset = offset;

    /// <summary>NewStdClock: a clock whose monotonic readings start at zero.</summary>
    public static IClock NewStdClock() => new StdClock(default);

    /// <summary>NewHostClock: the cross-platform clock. Stopwatch is monotonic on every host.</summary>
    public static IClock NewHostClock() => new StdClock(default);

    /// <summary>A clock whose monotonic readings start at offset (restore after checkpoint).</summary>
    public static IClock WithOffset(MonotonicTime offset) => new StdClock(offset);

    public DateTime Now() => DateTime.UtcNow;

    public MonotonicTime NowMonotonic()
    {
        long elapsed = Stopwatch.GetTimestamp() - _baseTicks;
        // Stopwatch counts nanoseconds on Linux; skip the 128-bit division there.
        long ns = Stopwatch.Frequency == 1_000_000_000 ? elapsed : (long)((Int128)elapsed * 1_000_000_000 / Stopwatch.Frequency);
        if (ns < 0)
        {
            throw new InvalidOperationException($"got negative duration = {new Duration(ns)} since base time");
        }
        return _monotonicOffset.Add(new Duration(ns));
    }

    public ITimer AfterFunc(Duration d, Action f) => new StdTimer(d, f);
}

/// <summary>A timer on System.Threading.Timer with Go time.Timer Stop and Reset semantics.</summary>
public sealed class StdTimer : ITimer
{
    internal readonly Lock _mu = new();
    internal readonly Action _f;
    internal Timer? _t;
    internal bool _pending;
    internal long _generation;

    /// <summary>Starts a timer that calls f after d (time.AfterFunc).</summary>
    public StdTimer(Duration d, Action f)
    {
        _f = f;
        Reset(d);
    }

    private void Fire(long generation)
    {
        lock (_mu)
        {
            // A callback from an earlier schedule may run late; ignore it.
            if (!_pending || generation != _generation)
            {
                return;
            }
            _pending = false;
        }
        _f();
    }

    public bool Stop()
    {
        lock (_mu)
        {
            bool was = _pending;
            _pending = false;
            _generation++;
            _t?.Dispose();
            _t = null;
            return was;
        }
    }

    public void Reset(Duration d)
    {
        lock (_mu)
        {
            _pending = true;
            long gen = ++_generation;
            _t?.Dispose();
            long ms = Math.Max(0, (d.Nanoseconds() + 999_999) / 1_000_000);
            _t = new Timer(static s => { var (t, g) = ((StdTimer, long))s!; t.Fire(g); }, (this, gen), ms, Timeout.Infinite);
        }
    }
}

/// <summary>
/// A cancellable unit of work that runs under a lock (tcpip.Job). Cancel
/// guarantees the function does not run, even if its timer already fired,
/// as long as the caller holds the lock.
/// </summary>
public sealed class Job
{
    internal sealed class Instance
    {
        public ITimer? Timer;
        public MonotonicTime Deadline;
        public bool Done;

        // Set on an instance a checkpoint loaded with a done flag, whose
        // timer (not saved) is gone; Restore schedules it again if not done.
        public bool Loaded;

        // Reports whether Go's done pointer is set: the instance was
        // scheduled, here or before a checkpoint.
        public bool HasDone => Timer is not null || Loaded;
    }

    internal readonly IClock _clock;
    internal Instance _instance = new();
    internal Lock _locker;
    internal Action _fn;

    private Job(IClock c, Lock l, Action f)
    {
        _clock = c;
        _locker = l;
        _fn = f;
    }

    /// <summary>NewJob: a job that runs f under l when scheduled on c.</summary>
    public static Job NewJob(IClock c, Lock l, Action f) => new(c, l, f);

    /// <summary>Prevents the job from running. The caller must hold the job's lock.</summary>
    public void Cancel()
    {
        Instance i = _instance;
        if (i.Timer is not null)
        {
            i.Timer.Stop();
            i.Done = true;
        }
        _instance = new Instance();
    }

    /// <summary>Reports whether a scheduled run is pending that fires at or before deadline.</summary>
    public bool PendingBy(MonotonicTime deadline)
    {
        Instance i = _instance;
        return i.Timer is not null && !i.Done && !i.Deadline.After(deadline);
    }

    /// <summary>Schedules the job to run after d. The caller must hold the lock and have cancelled earlier schedules.</summary>
    public void Schedule(Duration d)
    {
        var inst = new Instance { Deadline = _clock.NowMonotonic().Add(d) };
        Lock locker = _locker;
        inst.Timer = _clock.AfterFunc(d, () =>
        {
            lock (locker)
            {
                if (inst.Done)
                {
                    return;
                }
                inst.Done = true;
                _fn();
            }
        });
        _instance = inst;
    }

    /// <summary>Restores the lock and function after a checkpoint and reschedules a pending run.</summary>
    public void Restore(Lock l, Action f)
    {
        _locker = l;
        _fn = f;
        if (_instance.HasDone && !_instance.Done)
        {
            Schedule(_instance.Deadline.Sub(_clock.NowMonotonic()));
        }
    }

    /// <summary>
    /// Sets the instance a checkpoint saved (Go: the stateify load of
    /// jobInstance): its deadline, and its done flag, which is null for a
    /// job never scheduled or cancelled. Restore schedules a loaded pending
    /// instance again.
    /// </summary>
    internal void LoadInstance(MonotonicTime deadline, bool? done) =>
        _instance = new Instance { Deadline = deadline, Done = done ?? false, Loaded = done is not null };
}
