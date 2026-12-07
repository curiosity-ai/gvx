// Port of pkg/tcpip/faketime/faketime.go.
//
// Go keeps the manual clock as a time.Time with nanosecond precision. The
// port keeps nanoseconds since the Unix epoch and converts to DateTime (100 ns
// ticks) only in Now. Timers that are due immediately run on the thread pool,
// as Go runs them on goroutines; Advance waits for them.

using System.Text;
using Gvx.Time;

namespace Gvx.Tcpip.Faketime;

/// <summary>A clock that never advances and whose timers never fire (faketime.NullClock).</summary>
public sealed class NullClock : IClock
{
    /// <summary>The Go zero time.</summary>
    public DateTime Now() => DateTime.MinValue;

    /// <summary>The zero monotonic time.</summary>
    public MonotonicTime NowMonotonic() => default;

    /// <summary>Returns a timer that never fires.</summary>
    public ITimer AfterFunc(Duration d, Action f) => new NullTimer();

    private sealed class NullTimer : ITimer
    {
        public bool Stop() => true;

        public void Reset(Duration d)
        {
        }
    }
}

/// <summary>A clock that moves only when <see cref="Advance"/> is called (faketime.ManualClock).</summary>
public sealed class ManualClock : IClock
{
    private readonly RunningTimers _runningTimers = new();
    private readonly ReaderWriterLockSlim _mu = new();

    // Guarded by _mu. Times are nanoseconds since the Unix epoch.
    private long _now;
    private readonly PriorityQueue<long, long> _times = new();
    private readonly Dictionary<long, HashSet<ManualTimer>> _timers = [];

    /// <summary>Creates a clock at the Unix epoch (NewManualClock).</summary>
    public static ManualClock NewManualClock() => new();

    /// <summary>The current time, truncated to 100 ns DateTime ticks.</summary>
    public DateTime Now() => DateTime.UnixEpoch.AddTicks(NowNanoseconds() / 100);

    /// <summary>The current time in nanoseconds since the Unix epoch, without truncation.</summary>
    public long NowNanoseconds()
    {
        _mu.EnterReadLock();
        try
        {
            return _now;
        }
        finally
        {
            _mu.ExitReadLock();
        }
    }

    /// <summary>The time since the Unix epoch as a monotonic reading.</summary>
    public MonotonicTime NowMonotonic() => default(MonotonicTime).Add(new Duration(NowNanoseconds()));

    /// <summary>Schedules f to run when the clock reaches now + d. d &lt;= 0 runs f at once on another thread.</summary>
    public ITimer AfterFunc(Duration d, Action f)
    {
        var mt = new ManualTimer(this, f);
        _mu.EnterWriteLock();
        try
        {
            lock (mt.Mu)
            {
                ResetTimerLocked(mt, d);
            }
        }
        finally
        {
            _mu.ExitWriteLock();
        }
        return mt;
    }

    private void ResetTimerLocked(ManualTimer mt, Duration d)
    {
        if (mt.Active)
        {
            throw new InvalidOperationException("tried to reset an active timer");
        }

        long t = _now + d.Nanoseconds();
        if (!(_now < t))
        {
            _runningTimers.Add(Task.Run(mt.F));
            return;
        }

        mt.FiresAt = t;
        mt.Active = true;
        if (!_timers.TryGetValue(t, out HashSet<ManualTimer>? timers))
        {
            timers = [];
            _timers[t] = timers;
            _times.Enqueue(t, t);
        }
        timers.Add(mt);
    }

    private void StopTimerLocked(ManualTimer mt)
    {
        long t = mt.FiresAt;
        bool active = mt.Active;
        mt.FiresAt = 0;
        mt.Active = false;
        if (!active)
        {
            throw new InvalidOperationException("tried to stop an inactive timer");
        }
        if (!_timers.TryGetValue(t, out HashSet<ManualTimer>? timers))
        {
            var err = new StringBuilder($"tried to stop an active timer but the clock does not have anything scheduled for the timer @ t = {t}\nScheduled timers @:");
            foreach (long at in _timers.Keys)
            {
                err.Append(at).Append('\n');
            }
            throw new InvalidOperationException(err.ToString());
        }
        if (!timers.Remove(mt))
        {
            throw new InvalidOperationException($"did not have an entry in timers for an active timer @ t = {t}");
        }
        if (timers.Count == 0)
        {
            _timers.Remove(t);
        }
    }

    /// <summary>Runs the jobs scheduled to run now (Advance(0)).</summary>
    public void RunImmediatelyScheduledJobs() => Advance(Duration.Zero);

    /// <summary>Moves the clock forward by d, running each timer that comes due in time order.</summary>
    public void Advance(Duration d)
    {
        _runningTimers.Wait();

        _mu.EnterWriteLock();
        try
        {
            long until = _now + d.Nanoseconds();
            while (_times.TryPeek(out long t, out _))
            {
                if (t > until)
                {
                    break;
                }
                _times.Dequeue();

                // Stopped timers leave their time in the heap, as in Go; the
                // map then has no entry and nothing fires.
                _timers.Remove(t, out HashSet<ManualTimer>? timers);
                timers ??= [];
                _now = t;

                foreach (ManualTimer mt in timers)
                {
                    lock (mt.Mu)
                    {
                        mt.FiresAt = 0;
                        mt.Active = false;
                    }
                }

                _mu.ExitWriteLock();
                try
                {
                    foreach (ManualTimer mt in timers)
                    {
                        mt.F();
                    }
                    _runningTimers.Wait();
                }
                finally
                {
                    _mu.EnterWriteLock();
                }
            }
            _now = until;
        }
        finally
        {
            _mu.ExitWriteLock();
        }
    }

    private void ResetTimer(ManualTimer mt, Duration d)
    {
        _mu.EnterWriteLock();
        try
        {
            lock (mt.Mu)
            {
                if (mt.Active)
                {
                    StopTimerLocked(mt);
                }
                ResetTimerLocked(mt, d);
            }
        }
        finally
        {
            _mu.ExitWriteLock();
        }
    }

    private bool StopTimer(ManualTimer mt)
    {
        _mu.EnterWriteLock();
        try
        {
            lock (mt.Mu)
            {
                if (!mt.Active)
                {
                    return false;
                }
                StopTimerLocked(mt);
                return true;
            }
        }
        finally
        {
            _mu.ExitWriteLock();
        }
    }

    /// <summary>Tracks timers running on other threads (Go notificationChannels).</summary>
    private sealed class RunningTimers
    {
        private readonly Lock _mu = new();
        private List<Task> _tasks = [];

        public void Add(Task t)
        {
            lock (_mu)
            {
                _tasks.Add(t);
            }
        }

        public void Wait()
        {
            while (true)
            {
                List<Task> tasks;
                lock (_mu)
                {
                    tasks = _tasks;
                    _tasks = [];
                }
                if (tasks.Count == 0)
                {
                    break;
                }
                foreach (Task t in tasks)
                {
                    t.Wait();
                }
            }
        }
    }

    private sealed class ManualTimer(ManualClock clock, Action f) : ITimer
    {
        public readonly Lock Mu = new();
        public readonly Action F = f;

        // Guarded by Mu. Active replaces Go's non-zero firesAt test.
        public long FiresAt;
        public bool Active;

        public void Reset(Duration d) => clock.ResetTimer(this, d);

        public bool Stop() => clock.StopTimer(this);
    }
}
