// A waiter that runs its awaiting continuation on the notifying thread.
//
// No Go file ports to this one. Go hands readiness to a goroutine: the
// notifier goroutine readies the waiter, and the waiter usually runs on the
// same OS thread without a host wakeup. A .NET thread blocked on a
// Notification must be woken by the host scheduler instead, which costs a
// cross-thread round trip (about 2.5 us here). A waiter that awaits
// ReadinessWaiter.WaitAsync gets the goroutine behavior: the fdnotifier
// thread runs the continuation inline when the event arrives.

using System.Threading.Tasks.Sources;
using Gvx.Waiter;

namespace Gvx.Fdnotifier;

/// <summary>
/// A one-slot event listener with an awaitable wait (the async twin of
/// Go's buffered <c>chan struct{}</c> entry). Events that arrive with no
/// waiter stay pending and complete the next wait at once. The continuation
/// runs synchronously on the notifying thread, under the notifier's locks,
/// so it must not call fdnotifier functions or block; it should do its
/// work and await again, or leave with <c>await Task.Yield()</c>.
/// </summary>
public sealed class ReadinessWaiter : IEventListener, IValueTaskSource<EventMask>
{
    private readonly Lock _mu = new();
    private ManualResetValueTaskSourceCore<EventMask> _core = new() { RunContinuationsAsynchronously = false };
    private bool _waiting;
    private EventMask _pending;

    /// <summary>
    /// Completes when an event arrives, or at once if one is pending, and
    /// returns the union of the events. Only one wait may be outstanding.
    /// </summary>
    public ValueTask<EventMask> WaitAsync()
    {
        lock (_mu)
        {
            if (_pending != 0)
            {
                EventMask m = _pending;
                _pending = 0;
                return new ValueTask<EventMask>(m);
            }
            if (_waiting)
            {
                throw new InvalidOperationException("ReadinessWaiter already has a waiter");
            }
            _core.Reset();
            _waiting = true;
            return new ValueTask<EventMask>(this, _core.Version);
        }
    }

    /// <inheritdoc/>
    public void NotifyEvent(EventMask mask)
    {
        lock (_mu)
        {
            if (!_waiting)
            {
                _pending |= mask;
                return;
            }
            _waiting = false;
        }
        // Runs the continuation inline, outside this waiter's lock.
        _core.SetResult(mask);
    }

    EventMask IValueTaskSource<EventMask>.GetResult(short token) => _core.GetResult(token);

    ValueTaskSourceStatus IValueTaskSource<EventMask>.GetStatus(short token) => _core.GetStatus(token);

    void IValueTaskSource<EventMask>.OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags) =>
        _core.OnCompleted(continuation, state, token, flags);
}
