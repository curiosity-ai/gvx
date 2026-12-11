// Port of pkg/tcpip/transport/tcp/timer.go.

using Gvx.Time;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>The state of a TCP timer (timerState).</summary>
internal enum TimerState
{
    Uninitialized,
    Disabled,
    Enabled,
    Orphaned,
}

/// <summary>
/// A timer that is cheap to re-arm: enabling it later than its pending clock
/// timer only moves the target, and the expiry handler re-arms the clock
/// timer when it fires early (timer).
/// </summary>
internal sealed class TcpTimer
{
    private TimerState _state;
    private IClock? _clock;

    // The time the timer should fire.
    internal MonotonicTime Target;

    // The time the underlying clock timer fires.
    private MonotonicTime _clockTarget;
    private ITimer? _timer;
    private Action? _callback;

    internal void Init(IClock clock, Action f)
    {
        _state = TimerState.Disabled;
        _clock = clock;
        _callback = f;
    }

    /// <summary>Stops the clock timer and resets the timer to uninitialized (cleanup).</summary>
    internal void Cleanup()
    {
        if (_timer is null)
        {
            return;
        }
        _timer.Stop();
        _state = TimerState.Uninitialized;
        _clock = null;
        Target = default;
        _clockTarget = default;
        _timer = null;
        _callback = null;
    }

    internal bool IsUninitialized() => _state == TimerState.Uninitialized;

    /// <summary>
    /// Reports whether the timer expired; when it fired early it re-arms the
    /// clock timer and returns false (checkExpiration).
    /// </summary>
    internal bool CheckExpiration()
    {
        if (_state == TimerState.Orphaned)
        {
            _state = TimerState.Disabled;
            return false;
        }
        MonotonicTime now = _clock!.NowMonotonic();
        if (now.Before(Target))
        {
            _clockTarget = Target;
            _timer!.Reset(Target.Sub(now));
            return false;
        }
        _state = TimerState.Disabled;
        return true;
    }

    internal void Disable()
    {
        if (_state != TimerState.Disabled)
        {
            _state = TimerState.Orphaned;
        }
    }

    internal bool Enabled() => _state == TimerState.Enabled;

    internal void Enable(Duration d)
    {
        Target = _clock!.NowMonotonic().Add(d);
        if (_state == TimerState.Disabled || Target.Before(_clockTarget))
        {
            _clockTarget = Target;
            ResetOrStart(d);
        }
        _state = TimerState.Enabled;
    }

    private void ResetOrStart(Duration d)
    {
        if (_timer is null)
        {
            _timer = _clock!.AfterFunc(d, _callback!);
        }
        else
        {
            _timer.Reset(d);
        }
    }
}
