// Port of pkg/sentry/ktime/sampled_timer.go and seqatomic_sampled_clock_unsafe.go.
//
// Go runs one goroutine per SampledTimer that waits on a time.Timer (the
// kicker) and a clock events channel. The port replaces both with an
// ITimerKicker from an ITimerScheduler. The default scheduler uses a
// System.Threading.Timer and the thread pool, so no thread is dedicated to
// a timer. Tests pass a deterministic scheduler.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Sync;
using Gvx.Waiter;

namespace Gvx.Sentry.Ktime;

/// <summary>A Clock that can drive a SampledTimer (Go: ktime.SampledClock).</summary>
public interface ISampledClock : IClock, IWaitable
{
    /// <summary>
    /// Returns the estimated wall time in nanoseconds until Now reaches t,
    /// given that Now recently returned now. May be zero or negative if t
    /// has passed.
    /// </summary>
    long WallTimeUntil(Time t, Time now);
}

/// <summary>Implements WallTimeUntil for clocks that advance at wall time rate (Go: ktime.WallRateClock).</summary>
public readonly struct WallRateClock
{
    /// <summary>Returns t.Sub(now).</summary>
    public long WallTimeUntil(Time t, Time now) => t.Sub(now);
}

/// <summary>Implements IWaitable for clocks without events (Go: ktime.NoClockEvents).</summary>
public sealed class NoClockEvents : IWaitable
{
    /// <summary>A shared instance.</summary>
    public static readonly NoClockEvents Instance = new();

    /// <summary>Always 0.</summary>
    public EventMask Readiness(EventMask mask) => 0;

    /// <summary>Does nothing.</summary>
    public Errno EventRegister(Entry e) => Errno.NOERRNO;

    /// <summary>Does nothing.</summary>
    public void EventUnregister(Entry e)
    {
    }
}

/// <summary>A waiter.Queue whose Readiness is 0, as SampledClock requires (Go: ktime.ClockEventsQueue).</summary>
public sealed class ClockEventsQueue : IWaitable
{
    /// <summary>The wrapped queue.</summary>
    public readonly Queue Queue = new();

    /// <summary>Always 0.</summary>
    public EventMask Readiness(EventMask mask) => 0;

    /// <summary>Registers e with the queue.</summary>
    public Errno EventRegister(Entry e)
    {
        Queue.EventRegister(e);
        return Errno.NOERRNO;
    }

    /// <summary>Unregisters e from the queue.</summary>
    public void EventUnregister(Entry e) => Queue.EventUnregister(e);

    /// <summary>Notifies waiters of mask.</summary>
    public void Notify(EventMask mask) => Queue.Notify(mask);
}

/// <summary>Receives wakeups from an <see cref="ITimerKicker"/>.</summary>
public interface ITimerTickTarget
{
    /// <summary>Checks for expirations and schedules the next wakeup.</summary>
    void Tick();
}

/// <summary>
/// Wakes a SampledTimer. Replaces Go's per-timer goroutine, its time.Timer,
/// and its clock events channel.
/// </summary>
public interface ITimerKicker
{
    /// <summary>Schedules one Tick after ns nanoseconds, replacing any pending one. ns &lt;= 0 means now.</summary>
    void Reset(long ns);

    /// <summary>Cancels the pending scheduled Tick.</summary>
    void Stop();

    /// <summary>Requests an asynchronous Tick for a clock event. Pending requests coalesce.</summary>
    void Post();

    /// <summary>Releases the kicker. No Tick starts afterward.</summary>
    void Close();
}

/// <summary>Creates kickers for SampledTimers.</summary>
public interface ITimerScheduler
{
    /// <summary>Returns a kicker that calls target.Tick.</summary>
    ITimerKicker NewKicker(ITimerTickTarget target);
}

/// <summary>The default scheduler: System.Threading.Timer and the thread pool.</summary>
public sealed class ThreadPoolTimerScheduler : ITimerScheduler
{
    /// <summary>A shared instance.</summary>
    public static readonly ThreadPoolTimerScheduler Instance = new();

    /// <inheritdoc/>
    public ITimerKicker NewKicker(ITimerTickTarget target) => new Kicker(target);

    private sealed class Kicker : ITimerKicker, IThreadPoolWorkItem
    {
        // System.Threading.Timer accepts at most 0xFFFFFFFE milliseconds.
        private const long MaxDueMs = 0xFFFFFFFEL;

        private readonly ITimerTickTarget _target;
        private readonly System.Threading.Timer _timer;
        private int _posted;
        private volatile bool _closed;

        public Kicker(ITimerTickTarget target)
        {
            _target = target;
            _timer = new System.Threading.Timer(static s => ((Kicker)s!).Fire(), this, Timeout.Infinite, Timeout.Infinite);
        }

        public void Reset(long ns)
        {
            // Round up: an early wakeup only reschedules, but rounding down
            // could spin until the deadline.
            long ms = ns <= 0 ? 0 : (ns / 1_000_000) + (ns % 1_000_000 != 0 ? 1 : 0);
            _timer.Change(Math.Min(ms, MaxDueMs), Timeout.Infinite);
        }

        public void Stop() => _timer.Change(Timeout.Infinite, Timeout.Infinite);

        public void Post()
        {
            if (Interlocked.Exchange(ref _posted, 1) == 0)
            {
                ThreadPool.UnsafeQueueUserWorkItem(this, preferLocal: false);
            }
        }

        public void Close()
        {
            _closed = true;
            _timer.Dispose();
        }

        public void Execute()
        {
            Volatile.Write(ref _posted, 0);
            Fire();
        }

        private void Fire()
        {
            if (!_closed)
            {
                _target.Tick();
            }
        }
    }
}

/// <summary>
/// A Timer that samples an ISampledClock whenever an expiration is expected
/// (Go: ktime.SampledTimer).
/// </summary>
public sealed partial class SampledTimer : ITimer, ITimerTickTarget
{
    // Clock events that make the timer tick early (Go: timerTickEvents).
    private const EventMask TimerTickEvents = Ktime.ClockEventSet | Ktime.ClockEventRateIncrease;

    private readonly IListener _listener;
    private readonly ITimerScheduler _scheduler;
    private readonly Lock _mu = new();

    // SetClock writes _clock under _mu and a _clockSeq writer section.
    // Clock() reads it through SeqAtomic.Load.
    private SeqCount _clockSeq;
    private ISampledClock _clock;

    // Guarded by _mu.
    private Setting _setting;
    private PauseState _pauseState;

    // Fixed after Init. Go: kicker, entry, events.
    private ITimerKicker? _kicker;
    private Entry? _entry;

    private enum PauseState : byte
    {
        Unpaused,
        Paused,
        Destroyed,
    }

    /// <summary>Returns a stopped SampledTimer (Go: NewSampledTimer).</summary>
    public SampledTimer(ISampledClock clock, IListener listener)
        : this(clock, listener, ThreadPoolTimerScheduler.Instance)
    {
    }

    /// <summary>Returns a stopped SampledTimer whose wakeups come from scheduler.</summary>
    public SampledTimer(ISampledClock clock, IListener listener, ITimerScheduler scheduler)
    {
        _clock = clock;
        _listener = listener;
        _scheduler = scheduler;
        lock (_mu)
        {
            Init();
        }
    }

    /// <summary>
    /// Returns a timer loaded from a checkpoint (Go: the stateify load of
    /// SampledTimer). As in Go, a paused timer has no kicker until Resume.
    /// </summary>
    internal SampledTimer(ISampledClock clock, IListener listener, ITimerScheduler scheduler, Setting setting, byte pauseState)
    {
        _clock = clock;
        _listener = listener;
        _scheduler = scheduler;
        _setting = setting;
        _pauseState = (PauseState)pauseState;
        if (_pauseState == PauseState.Unpaused)
        {
            // Go's kicker would be nil here; the port needs one to rearm.
            InitKicker();
        }
    }

    // Preconditions: _mu is held, or the caller has exclusive access.
    private void Init()
    {
        if (_kicker is not null)
        {
            return;
        }
        InitKicker();
        // Go: time.NewTimer(0) fires once at once.
        _kicker!.Reset(0);
    }

    private void InitKicker()
    {
        _kicker = _scheduler.NewKicker(this);
        _entry = new Entry(new EventListener(_kicker), TimerTickEvents);
        Errno err = _clock.EventRegister(_entry);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.ToString());
        }
    }

    /// <inheritdoc/>
    public void Destroy()
    {
        lock (_mu)
        {
            _setting.Enabled = false;
            _pauseState = PauseState.Destroyed;
        }
        // A timer loaded paused has no kicker until Resume.
        if (_kicker is null)
        {
            return;
        }
        _kicker.Stop();
        _clock.EventUnregister(_entry!);
        _kicker.Close();
    }

    /// <inheritdoc/>
    public void Pause()
    {
        lock (_mu)
        {
            if (_pauseState != PauseState.Unpaused)
            {
                return;
            }
            _pauseState = PauseState.Paused;
            _kicker?.Stop();
        }
    }

    /// <inheritdoc/>
    public void Resume()
    {
        lock (_mu)
        {
            if (_pauseState != PauseState.Paused)
            {
                return;
            }
            _pauseState = PauseState.Unpaused;
            Init();
            // Go ticks at once; a tick of a disabled timer changes nothing,
            // so skip the wakeup (a checkpoint resumes every timer).
            if (_setting.Enabled)
            {
                _kicker!.Reset(0);
            }
        }
    }

    /// <inheritdoc/>
    public IClock Clock() => SeqAtomic.Load(ref _clockSeq, ref _clock);

    /// <inheritdoc/>
    public (Time Now, Setting Setting) Get()
    {
        // Read the clock before locking; it rarely changes.
        ISampledClock unlockedClock = SeqAtomic.Load(ref _clockSeq, ref _clock);
        Time now = unlockedClock.Now();
        lock (_mu)
        {
            if (_pauseState != PauseState.Unpaused)
            {
                ThrowPaused("Get");
            }
            if (!ReferenceEquals(_clock, unlockedClock))
            {
                now = _clock.Now();
            }
            (Setting s, ulong exp) = _setting.At(now);
            _setting = s;
            if (exp > 0)
            {
                _listener.NotifyTimer(exp);
            }
            ResetKickerLocked(now);
            return (now, s);
        }
    }

    /// <inheritdoc/>
    public (Time Now, Setting Old) Set(Setting s, Action? f)
    {
        ISampledClock unlockedClock = SeqAtomic.Load(ref _clockSeq, ref _clock);
        Time now = unlockedClock.Now();
        lock (_mu)
        {
            if (_pauseState != PauseState.Unpaused)
            {
                ThrowPaused("Set");
            }
            if (!ReferenceEquals(_clock, unlockedClock))
            {
                now = _clock.Now();
            }
            (Setting oldS, ulong oldExp) = _setting.At(now);
            if (oldExp > 0)
            {
                _listener.NotifyTimer(oldExp);
            }
            f?.Invoke();
            (Setting newS, ulong newExp) = s.At(now);
            _setting = newS;
            if (newExp > 0)
            {
                _listener.NotifyTimer(newExp);
            }
            ResetKickerLocked(now);
            return (now, oldS);
        }
    }

    /// <summary>
    /// Like Set, but first switches the timer to clock c. The returned time
    /// is according to the previous clock.
    /// </summary>
    public (Time Now, Setting Old) SetWithClock(ISampledClock c, Setting s, Action? f)
    {
        lock (_mu)
        {
            if (_pauseState != PauseState.Unpaused)
            {
                ThrowPaused("SetWithClock");
            }
            Time now = _clock.Now();
            (Setting oldS, ulong oldExp) = _setting.At(now);
            if (oldExp > 0)
            {
                _listener.NotifyTimer(oldExp);
            }
            f?.Invoke();
            Time newNow = now;
            ISampledClock oldC = _clock;
            if (!ReferenceEquals(oldC, c))
            {
                SwitchClockLocked(oldC, c);
                newNow = c.Now();
            }
            (Setting newS, ulong newExp) = s.At(newNow);
            _setting = newS;
            if (newExp > 0)
            {
                _listener.NotifyTimer(newExp);
            }
            ResetKickerLocked(newNow);
            return (now, oldS);
        }
    }

    /// <summary>Atomically changes the timer's clock and setting.</summary>
    public void SetClock(ISampledClock c, Setting s)
    {
        Time now = default;
        if (s.Enabled)
        {
            now = c.Now();
        }
        lock (_mu)
        {
            _setting = s;
            ISampledClock oldC = _clock;
            if (!ReferenceEquals(oldC, c))
            {
                SwitchClockLocked(oldC, c);
            }
            ResetKickerLocked(now);
        }
    }

    private void SwitchClockLocked(ISampledClock oldC, ISampledClock c)
    {
        oldC.EventUnregister(_entry!);
        Errno err = c.EventRegister(_entry!);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.ToString());
        }
        _clockSeq.BeginWrite();
        _clock = c;
        _clockSeq.EndWrite();
    }

    /// <summary>Checks for expirations now and schedules the next check (Go: tick).</summary>
    public void Tick()
    {
        ISampledClock unlockedClock = SeqAtomic.Load(ref _clockSeq, ref _clock);
        Time now = unlockedClock.Now();
        lock (_mu)
        {
            if (_pauseState != PauseState.Unpaused)
            {
                return;
            }
            if (!ReferenceEquals(_clock, unlockedClock))
            {
                now = _clock.Now();
            }
            (Setting s, ulong exp) = _setting.At(now);
            _setting = s;
            if (exp > 0)
            {
                _listener.NotifyTimer(exp);
            }
            ResetKickerLocked(now);
        }
    }

    private void ResetKickerLocked(Time now)
    {
        if (_setting.Enabled)
        {
            // WallTimeUntil may be negative; the kicker treats that as 0.
            _kicker!.Reset(_clock.WallTimeUntil(_setting.Next, now));
        }
        // Go does not stop the kicker when disabled: most calls come from
        // the timer's own wakeup, after the kicker already fired.
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ThrowPaused(string method) =>
        throw new InvalidOperationException($"SampledTimer(0x{RuntimeHelpers.GetHashCode(this):x}).{method} called in pause state {(byte)_pauseState}");

    private sealed class EventListener(ITimerKicker kicker) : IEventListener
    {
        public void NotifyEvent(EventMask mask) => kicker.Post();
    }
}
