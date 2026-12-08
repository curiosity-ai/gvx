// Port of pkg/sentry/kernel/posixtimer.go: POSIX interval timers
// (timer_create(2) and friends).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Ktime;
using KtimePkg = Gvx.Sentry.Ktime.Ktime;
using ITimer = Gvx.Sentry.Ktime.ITimer;

namespace Gvx.Sentry.Kernel;

/// <summary>A POSIX interval timer as described by timer_create(2) (Go: IntervalTimer).</summary>
public sealed partial class IntervalTimer : IListener, ISignalTimer
{
    private ITimer? _timer;

    // The clock the timer was created with. The timer runs on it, except when
    // armed with a relative CLOCK_REALTIME time.
    private readonly IClock _clock;

    // If _target is not null, it receives _signo from expirations; _group
    // makes the signals thread-group-directed.
    private Task? _target;
    private Signal _signo;
    private readonly TimerID _id;
    private readonly ulong _sigval;
    private bool _group;

    // TimerSettingChanged as a cached delegate, so Settime does not allocate.
    private readonly Action _settingChanged;

    // Protected by the target's signal mutex.
    private bool _sigpending;
    private bool _sigorphan;
    private ulong _overrunCur;
    private ulong _overrunLast;

    private IntervalTimer(IClock clock, TimerID id, ulong sigval)
    {
        _clock = clock;
        _id = id;
        _sigval = sigval;
        _settingChanged = TimerSettingChanged;
    }

    /// <summary>Releases the timer's resources (Go: DestroyTimer).</summary>
    public void DestroyTimer()
    {
        _timer!.Destroy();
        TimerSettingChanged();
        // A destroyed timer may still be reachable from a pending signal.
        _timer = null;
    }

    private void TimerSettingChanged()
    {
        if (_target is null)
        {
            return;
        }
        var sh = _target.Tg.SignalLock();
        try
        {
            _sigorphan = true;
            _overrunCur = 0;
            _overrunLast = 0;
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    /// <summary>Pauses the timer (Go: PauseTimer).</summary>
    public void PauseTimer() => _timer!.Pause();

    /// <summary>Resumes the timer (Go: ResumeTimer).</summary>
    public void ResumeTimer() => _timer!.Resume();

    /// <inheritdoc/>
    public void UpdateDequeuedSignalLocked(ref SignalInfo si)
    {
        _sigpending = false;
        if (_sigorphan)
        {
            return;
        }
        _overrunLast = _overrunCur;
        _overrunCur = 0;
        si.SetOverrun(SaturateI32FromU64(_overrunLast));
    }

    /// <inheritdoc/>
    public void SignalRejectedLocked()
    {
        _sigpending = false;
        if (_sigorphan)
        {
            return;
        }
        _overrunCur++;
    }

    /// <inheritdoc/>
    public void NotifyTimer(ulong exp)
    {
        var target = _target;
        if (target is null)
        {
            return;
        }
        var sh = target.Tg.SignalLock();
        try
        {
            if (_sigpending)
            {
                _overrunCur += exp;
                return;
            }
            // _sigpending must be set before sending, so that a discarded
            // signal can unset it.
            _sigpending = true;
            _sigorphan = false;
            _overrunCur += exp - 1;
            var si = new SignalInfo { Signo = (int)_signo.Value, Code = (int)Linux.SI_TIMER };
            si.SetTimerID(_id);
            si.SetSigval(_sigval);
            if (target.SendSignalTimerLocked(si, _group, false, this) != Errno.NOERRNO)
            {
                SignalRejectedLocked();
            }
        }
        finally
        {
            sh.Mu.Exit();
        }
    }

    internal static int SaturateI32FromU64(ulong x) => x > int.MaxValue ? int.MaxValue : (int)x;

    internal static Errno Create(Task t, IClock c, Sigevent? sigev, out TimerID idOut)
    {
        idOut = default;
        var tg = t.Tg;
        lock (tg.TimerMu)
        {
            // Allocate a timer ID.
            int id;
            int end = tg.NextTimerID;
            while (true)
            {
                id = tg.NextTimerID;
                bool ok = tg.Timers.ContainsKey(id);
                tg.NextTimerID++;
                if (tg.NextTimerID < 0)
                {
                    tg.NextTimerID = 0;
                }
                if (!ok)
                {
                    break;
                }
                if (tg.NextTimerID == end)
                {
                    return Errno.EAGAIN;
                }
            }
            // A null sigevent means SIGALRM with the timer ID as its value
            // (kernel/time/posix-timers.c:do_timer_create()).
            var sev = sigev ?? new Sigevent { Signo = (int)Linux.SIGALRM, Notify = Linux.SIGEV_SIGNAL, Value = (ulong)id };
            var it = new IntervalTimer(c, new TimerID(id), sev.Value);
            switch (sev.Notify)
            {
                case Linux.SIGEV_NONE:
                    break;
                case Linux.SIGEV_SIGNAL:
                case Linux.SIGEV_THREAD:
                    // SIGEV_THREAD is implemented by libc; to the kernel it is
                    // SIGEV_SIGNAL.
                    it._target = tg.LeaderLocked;
                    it._group = true;
                    break;
                case Linux.SIGEV_THREAD_ID:
                    {
                        Task? target;
                        tg.Pidns.Owner.Mu.RLock();
                        try
                        {
                            tg.Pidns.Tasks.TryGetValue(new ThreadID(sev.Tid), out target);
                        }
                        finally
                        {
                            tg.Pidns.Owner.Mu.RUnlock();
                        }
                        if (target is null || target.Tg != tg)
                        {
                            return Errno.EINVAL;
                        }
                        it._target = target;
                        break;
                    }
                default:
                    return Errno.EINVAL;
            }
            if (sev.Notify != Linux.SIGEV_NONE)
            {
                it._signo = new Signal(sev.Signo);
                if (!it._signo.IsValid())
                {
                    return Errno.EINVAL;
                }
            }
            it._timer = c.NewTimer(it);
            tg.Timers[id] = it;
            idOut = new TimerID(id);
            return Errno.NOERRNO;
        }
    }

    internal Errno Settime(Task t, Itimerspec its, bool abs, out Itimerspec old)
    {
        old = default;
        // As on Linux, relative CLOCK_REALTIME timers run on CLOCK_MONOTONIC,
        // so discontinuous changes of the realtime clock do not change their
        // duration.
        var c = _clock;
        if (!abs && c == t.K.RealtimeClock())
        {
            c = t.K.MonotonicClock();
        }
        var err = KtimePkg.SettingFromItimerspec(its, abs, c, out var newS);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Ktime.Time tm;
        Setting oldS;
        if (c == _timer!.Clock())
        {
            (tm, oldS) = _timer.Set(newS, _settingChanged);
        }
        else
        {
            // Only CLOCK_REALTIME timers change clocks, and timers on the
            // Timekeeper's clocks are SampledTimers.
            (tm, oldS) = ((SampledTimer)_timer).SetWithClock((ISampledClock)c, newS, _settingChanged);
        }
        old = KtimePkg.ItimerspecFromSetting(tm, oldS);
        return Errno.NOERRNO;
    }

    internal Itimerspec Gettime()
    {
        var (tm, s) = _timer!.Get();
        return KtimePkg.ItimerspecFromSetting(tm, s);
    }

    internal int OverrunLast => SaturateI32FromU64(_overrunLast);
}

public sealed partial class Task
{
    /// <summary>Implements timer_create(2) (Go: IntervalTimerCreate). A null sigev means the default.</summary>
    public Errno IntervalTimerCreate(IClock c, Sigevent? sigev, out TimerID id) => IntervalTimer.Create(this, c, sigev, out id);

    /// <summary>Implements timer_delete(2) (Go: IntervalTimerDelete).</summary>
    public Errno IntervalTimerDelete(TimerID id)
    {
        IntervalTimer? it;
        lock (Tg.TimerMu)
        {
            if (!Tg.Timers.Remove(id.Value, out it))
            {
                return Errno.EINVAL;
            }
            it.DestroyTimer();
        }
        return Errno.NOERRNO;
    }

    /// <summary>Implements timer_settime(2) (Go: IntervalTimerSettime).</summary>
    public Errno IntervalTimerSettime(TimerID id, Itimerspec its, bool abs, out Itimerspec old)
    {
        lock (Tg.TimerMu)
        {
            if (!Tg.Timers.TryGetValue(id.Value, out var it))
            {
                old = default;
                return Errno.EINVAL;
            }
            return it.Settime(this, its, abs, out old);
        }
    }

    /// <summary>Implements timer_gettime(2) (Go: IntervalTimerGettime).</summary>
    public Errno IntervalTimerGettime(TimerID id, out Itimerspec its)
    {
        lock (Tg.TimerMu)
        {
            if (!Tg.Timers.TryGetValue(id.Value, out var it))
            {
                its = default;
                return Errno.EINVAL;
            }
            its = it.Gettime();
            return Errno.NOERRNO;
        }
    }

    /// <summary>Implements timer_getoverrun(2) (Go: IntervalTimerGetoverrun). Runs on the task goroutine.</summary>
    public Errno IntervalTimerGetoverrun(TimerID id, out int overrun)
    {
        lock (Tg.TimerMu)
        {
            if (!Tg.Timers.TryGetValue(id.Value, out var it))
            {
                overrun = 0;
                return Errno.EINVAL;
            }
            // Either the timer has no target, or its target is in t's group,
            // whose signal handlers cannot change while t runs this.
            lock (Tg.SignalHandlersField.Mu)
            {
                overrun = it.OverrunLast;
            }
            return Errno.NOERRNO;
        }
    }
}
