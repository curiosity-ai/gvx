// Port of pkg/sentry/ktime/synthetic_timer.go.
//
// Go indexes enabled timers in a generated segment set (synthetic_timer_set.go
// with uint64_range.go) keyed by expiration time, holding an intrusive list
// (synthetic_timer_list.go) of timers per key. The port uses an indexed
// binary min-heap ordered by (expiration, insertion sequence). Timers with
// equal expirations expire in insertion order, as Go's per-key lists do.

using System.Runtime.CompilerServices;
using AtomicInt64 = Gvx.AtomicBitops.Int64;

namespace Gvx.Sentry.Ktime;

/// <summary>A Timer driven by a SyntheticClock (Go: ktime.SyntheticTimer).</summary>
public sealed partial class SyntheticTimer : ITimer
{
    private readonly SyntheticClock _clock;
    private readonly IListener _listener;

    // Guarded by _clock.Mu.
    internal Setting SettingValue;

    // Heap position while enqueued, else -1. Guarded by _clock.Mu.
    internal int HeapIndex = -1;

    // Heap order: expiration, then insertion sequence. Guarded by _clock.Mu.
    internal ulong Key;
    internal ulong Seq;

    /// <summary>Returns a stopped timer on clock (Go: NewSyntheticTimer).</summary>
    public SyntheticTimer(SyntheticClock clock, IListener listener)
    {
        _clock = clock;
        _listener = listener;
    }

    internal IListener Listener => _listener;

    /// <inheritdoc/>
    public void Destroy()
    {
        lock (_clock.Mu)
        {
            if (SettingValue.Enabled)
            {
                SettingValue.Enabled = false;
                _clock.DelTimerLocked(this);
            }
        }
    }

    /// <summary>Does nothing: expirations follow the clock, which the caller must not advance.</summary>
    public void Pause()
    {
    }

    /// <summary>Does nothing.</summary>
    public void Resume()
    {
    }

    /// <inheritdoc/>
    public IClock Clock() => _clock;

    /// <inheritdoc/>
    public (Time Now, Setting Setting) Get()
    {
        lock (_clock.Mu)
        {
            // Expirations happen synchronously with clock changes, so the
            // setting is always current.
            return (_clock.NowLocked(), SettingValue);
        }
    }

    /// <inheritdoc/>
    public (Time Now, Setting Old) Set(Setting s, Action? f)
    {
        lock (_clock.Mu)
        {
            Time now = _clock.NowLocked();
            Setting oldS = SettingValue;
            (Setting newS, ulong newExp) = s.At(now);
            f?.Invoke();
            if (oldS != newS)
            {
                if (oldS.Enabled)
                {
                    _clock.DelTimerLocked(this);
                }
                SettingValue = newS;
                if (newS.Enabled)
                {
                    _clock.AddTimerLocked(this);
                }
            }
            if (newExp > 0)
            {
                _listener.NotifyTimer(newExp);
            }
            return (now, oldS);
        }
    }
}

/// <summary>A Clock whose time is set by Store or Add (Go: ktime.SyntheticClock).</summary>
public sealed partial class SyntheticClock : IClock
{
    internal readonly Lock Mu = new();

    // Written under Mu.
    private AtomicInt64 _now;

    // Enabled timers, a min-heap. Guarded by Mu.
    private SyntheticTimer[] _heap = new SyntheticTimer[4];
    private int _count;
    private ulong _seq;

    /// <inheritdoc/>
    public Time Now() => Time.FromNanoseconds(_now.Load());

    internal Time NowLocked() => Time.FromNanoseconds(_now.RacyLoad());

    /// <inheritdoc/>
    public ITimer NewTimer(IListener listener) => new SyntheticTimer(this, listener);

    /// <summary>Returns the earliest enqueued expiration, or false if no timer is enabled.</summary>
    public bool NextExpiration(out Time next)
    {
        lock (Mu)
        {
            if (_count == 0)
            {
                next = default;
                return false;
            }
            next = Time.FromNanoseconds((long)_heap[0].Key);
            return true;
        }
    }

    /// <summary>Sets the time to now and notifies expired timers. Precondition: now >= 0.</summary>
    public void Store(Time now)
    {
        lock (Mu)
        {
            SetTimeLocked(now.Nanoseconds());
        }
    }

    /// <summary>Advances the time by delta nanoseconds and notifies expired timers.</summary>
    public void Add(long delta)
    {
        lock (Mu)
        {
            SetTimeLocked(_now.RacyLoad() + delta);
        }
    }

    private void SetTimeLocked(long nowNS)
    {
        if (nowNS < 0)
        {
            ThrowInvalidTime(nowNS);
        }
        _now.Store(nowNS);
        Time now = Time.FromNanoseconds(nowNS);
        while (_count != 0 && (ulong)nowNS >= _heap[0].Key)
        {
            SyntheticTimer t = _heap[0];
            RemoveAt(0);
            (Setting s, ulong exp) = t.SettingValue.At(now);
            if (exp == 0)
            {
                ThrowUnexpired(nowNS, t);
            }
            t.SettingValue = s;
            t.Listener.NotifyTimer(exp);
            if (t.SettingValue.Enabled)
            {
                AddTimerLocked(t);
            }
        }
    }

    // Preconditions: Mu is held; t belongs to this clock and is enabled.
    internal void AddTimerLocked(SyntheticTimer t)
    {
        t.Key = (ulong)t.SettingValue.Next.Nanoseconds();
        t.Seq = _seq++;
        if (_count == _heap.Length)
        {
            Array.Resize(ref _heap, _count * 2);
        }
        int i = _count++;
        _heap[i] = t;
        t.HeapIndex = i;
        SiftUp(i);
    }

    // Preconditions: Mu is held; t belongs to this clock and is enqueued.
    internal void DelTimerLocked(SyntheticTimer t)
    {
        int i = t.HeapIndex;
        if (i < 0 || i >= _count || _heap[i] != t)
        {
            ThrowNotEnqueued(t);
        }
        RemoveAt(i);
    }

    private void RemoveAt(int i)
    {
        SyntheticTimer t = _heap[i];
        int last = --_count;
        if (i != last)
        {
            _heap[i] = _heap[last];
            _heap[i].HeapIndex = i;
            _heap[last] = null!;
            if (!SiftUp(i))
            {
                SiftDown(i);
            }
        }
        else
        {
            _heap[last] = null!;
        }
        t.HeapIndex = -1;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool Less(SyntheticTimer a, SyntheticTimer b) =>
        a.Key < b.Key || (a.Key == b.Key && a.Seq < b.Seq);

    private bool SiftUp(int i)
    {
        SyntheticTimer t = _heap[i];
        int start = i;
        while (i > 0)
        {
            int parent = (i - 1) >> 1;
            SyntheticTimer p = _heap[parent];
            if (!Less(t, p))
            {
                break;
            }
            _heap[i] = p;
            p.HeapIndex = i;
            i = parent;
        }
        _heap[i] = t;
        t.HeapIndex = i;
        return i != start;
    }

    private void SiftDown(int i)
    {
        SyntheticTimer t = _heap[i];
        int n = _count;
        while (true)
        {
            int child = (2 * i) + 1;
            if (child >= n)
            {
                break;
            }
            if (child + 1 < n && Less(_heap[child + 1], _heap[child]))
            {
                child++;
            }
            SyntheticTimer c = _heap[child];
            if (!Less(c, t))
            {
                break;
            }
            _heap[i] = c;
            c.HeapIndex = i;
            i = child;
        }
        _heap[i] = t;
        t.HeapIndex = i;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowInvalidTime(long nowNS) =>
        throw new InvalidOperationException($"invalid time {nowNS}");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowUnexpired(long nowNS, SyntheticTimer t) =>
        throw new InvalidOperationException($"ktime.SyntheticClock (time={nowNS}) contains enqueued timer 0x{RuntimeHelpers.GetHashCode(t):x} for time={t.Key} with unexpired setting {t.SettingValue}");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ThrowNotEnqueued(SyntheticTimer t) =>
        throw new InvalidOperationException($"ktime.SyntheticClock (time={_now.RacyLoad()}) does not contain enqueued timer 0x{RuntimeHelpers.GetHashCode(t):x} for time={(ulong)t.SettingValue.Next.Nanoseconds()} with setting {t.SettingValue}");
}
