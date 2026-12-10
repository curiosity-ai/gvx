// Replacement for Go's `make(chan struct{}, 1)` used as an edge-triggered
// signal: senders never block, at most one pending signal is kept, and a
// receiver consumes it.

using System.Runtime.CompilerServices;

namespace Gvx.Sync;

/// <summary>A one-slot, non-blocking signal (Go: buffered chan struct{} of capacity 1).</summary>
/// <remarks>
/// A receiver registers its thread's Parker, rechecks the signal, and parks.
/// Notify sets the signal and then reads the registrations; both sides use
/// full fences, so either the receiver sees the signal or Notify sees the
/// receiver. One receiver uses a lock-free slot; further concurrent
/// receivers go to a locked list. Waiting allocates nothing.
/// </remarks>
public sealed class Notification
{
    private int _pending;

    // The first registered receiver.
    private Parker? _waiter;

    // Further receivers; guarded by locking _extraMu.
    private List<Parker>? _extra;
    private int _extraCount;
    private readonly Lock _extraMu = new();

    /// <summary>Sends a signal unless one is pending (Go: select with default).</summary>
    public void Notify()
    {
        if (Interlocked.Exchange(ref _pending, 1) == 0)
        {
            Volatile.Read(ref _waiter)?.Unpark();
            if (Volatile.Read(ref _extraCount) != 0)
            {
                WakeExtra();
            }
        }
    }

    /// <summary>
    /// Sends a signal like Notify, but leaves the wakeup of the first
    /// registered receiver to the caller, which runs it after releasing a
    /// lock that the receiver takes next. The signal is visible at once, so
    /// a receiver that polls sees it before the wakeup.
    /// </summary>
    public DeferredWake NotifyDeferred()
    {
        if (Interlocked.Exchange(ref _pending, 1) == 0)
        {
            if (Volatile.Read(ref _extraCount) != 0)
            {
                WakeExtra();
            }
            return new DeferredWake(Volatile.Read(ref _waiter));
        }
        return default;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WakeExtra()
    {
        lock (_extraMu)
        {
            foreach (Parker p in _extra!)
            {
                p.Unpark();
            }
        }
    }

    /// <summary>Reports whether a signal is pending (Go: len(ch) > 0).</summary>
    public bool Pending => Volatile.Read(ref _pending) != 0;

    /// <summary>Consumes a pending signal without blocking.</summary>
    public bool TryReceive() => Volatile.Read(ref _pending) != 0 && Interlocked.Exchange(ref _pending, 0) != 0;

    /// <summary>Blocks until a signal arrives and consumes it.</summary>
    public void Receive() => Receive(Timeout.Infinite);

    /// <summary>Blocks for up to timeoutMs (Timeout.Infinite for no limit). Returns false on timeout.</summary>
    public bool Receive(int timeoutMs)
    {
        if (TryReceive())
        {
            return true;
        }
        return ReceiveAny3(this, null, null, timeoutMs < 0 ? -1 : timeoutMs * 1_000_000L) == 0;
    }

    /// <summary>
    /// Waits until a or b has a signal and consumes it (Go: select on two
    /// channels). Returns 0 for a, 1 for b, or -1 on timeout. a wins ties.
    /// A negative timeoutNs waits forever.
    /// </summary>
    public static int ReceiveAny(Notification a, Notification b, long timeoutNs) => ReceiveAny3(a, b, null, timeoutNs);

    /// <summary>
    /// Waits until a, b, or c has a signal and consumes it (Go: select on
    /// three channels, where a nil channel never fires). Returns 0, 1, or 2
    /// for the channel, or -1 on timeout. Earlier channels win ties. A
    /// negative timeoutNs waits forever.
    /// </summary>
    public static int ReceiveAny3(Notification? a, Notification? b, Notification? c, long timeoutNs)
    {
        int r = Poll(a, b, c);
        if (r >= 0 || timeoutNs == 0)
        {
            return r;
        }
        Parker self = Parker.CurrentForNotification;
        a?.Register(self);
        b?.Register(self);
        c?.Register(self);
        try
        {
            long deadline = timeoutNs < 0 ? long.MaxValue : Environment.TickCount64 + timeoutNs / 1_000_000;
            while (true)
            {
                // Registration was a full fence: a Notify from here on sees self.
                r = Poll(a, b, c);
                if (r >= 0)
                {
                    return r;
                }
                int wait = Timeout.Infinite;
                if (deadline != long.MaxValue)
                {
                    long left = deadline - Environment.TickCount64;
                    if (left <= 0)
                    {
                        return -1;
                    }
                    wait = left > int.MaxValue ? int.MaxValue : (int)left;
                }
                self.Park(wait);
            }
        }
        finally
        {
            a?.Unregister(self);
            b?.Unregister(self);
            c?.Unregister(self);
        }
    }

    private static int Poll(Notification? a, Notification? b, Notification? c)
    {
        if (a is not null && a.TryReceive())
        {
            return 0;
        }
        if (b is not null && b.TryReceive())
        {
            return 1;
        }
        if (c is not null && c.TryReceive())
        {
            return 2;
        }
        return -1;
    }

    private void Register(Parker p)
    {
        if (Interlocked.CompareExchange(ref _waiter, p, null) is null)
        {
            return;
        }
        RegisterExtra(p);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void RegisterExtra(Parker p)
    {
        lock (_extraMu)
        {
            (_extra ??= []).Add(p);
            Interlocked.Increment(ref _extraCount);
        }
    }

    private void Unregister(Parker p)
    {
        if (Interlocked.CompareExchange(ref _waiter, null, p) == p)
        {
            return;
        }
        UnregisterExtra(p);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void UnregisterExtra(Parker p)
    {
        lock (_extraMu)
        {
            if (_extra!.Remove(p))
            {
                Interlocked.Decrement(ref _extraCount);
            }
        }
    }
}

/// <summary>
/// The wakeup that <see cref="Notification.NotifyDeferred"/> left to its
/// caller. A late wakeup is harmless: receivers recheck their signals.
/// </summary>
public readonly struct DeferredWake
{
    private readonly Parker? _p;

    internal DeferredWake(Parker? p) => _p = p;

    /// <summary>Reports whether there is no receiver to wake.</summary>
    public bool IsEmpty => _p is null;

    /// <summary>Wakes the receiver.</summary>
    public void Wake() => _p?.Unpark();
}
