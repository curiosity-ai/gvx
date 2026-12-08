// Replacement for Go's `make(chan struct{}, 1)` used as an edge-triggered
// signal: senders never block, at most one pending signal is kept, and a
// receiver consumes it.

namespace Gvx.Sync;

/// <summary>A one-slot, non-blocking signal (Go: buffered chan struct{} of capacity 1).</summary>
public sealed class Notification
{
    // A plain object: Monitor.Wait needs monitor locking, which Lock does not offer.
    private readonly object _mu = new();
    private int _pending;
    private List<ManualResetEventSlim>? _wakers;

    /// <summary>Sends a signal unless one is pending (Go: select with default).</summary>
    public void Notify()
    {
        if (Interlocked.Exchange(ref _pending, 1) == 0)
        {
            lock (_mu)
            {
                Monitor.PulseAll(_mu);
                if (_wakers is { Count: > 0 } ws)
                {
                    foreach (var w in ws)
                    {
                        w.Set();
                    }
                }
            }
        }
    }

    /// <summary>Reports whether a signal is pending (Go: len(ch) > 0).</summary>
    public bool Pending => Volatile.Read(ref _pending) != 0;

    /// <summary>Consumes a pending signal without blocking.</summary>
    public bool TryReceive() => Interlocked.Exchange(ref _pending, 0) != 0;

    /// <summary>Blocks until a signal arrives and consumes it.</summary>
    public void Receive() => Receive(Timeout.Infinite);

    /// <summary>Blocks for up to timeoutMs (Timeout.Infinite for no limit). Returns false on timeout.</summary>
    public bool Receive(int timeoutMs)
    {
        if (TryReceive())
        {
            return true;
        }
        long deadline = timeoutMs < 0 ? long.MaxValue : Environment.TickCount64 + timeoutMs;
        lock (_mu)
        {
            while (!TryReceive())
            {
                long left = deadline == long.MaxValue ? Timeout.Infinite : deadline - Environment.TickCount64;
                if (deadline != long.MaxValue && left <= 0)
                {
                    return false;
                }
                Monitor.Wait(_mu, left > int.MaxValue ? int.MaxValue : (int)left);
            }
        }
        return true;
    }

    /// <summary>
    /// Waits until a or b has a signal and consumes it (Go: select on two
    /// channels). Returns 0 for a, 1 for b, or -1 on timeout. a wins ties.
    /// A negative timeoutNs waits forever.
    /// </summary>
    public static int ReceiveAny(Notification a, Notification b, long timeoutNs)
    {
        using var wake = new ManualResetEventSlim(false);
        a.AddWaker(wake);
        b.AddWaker(wake);
        try
        {
            long deadline = timeoutNs < 0 ? long.MaxValue : Environment.TickCount64 + timeoutNs / 1_000_000;
            while (true)
            {
                wake.Reset();
                if (a.TryReceive())
                {
                    return 0;
                }
                if (b.TryReceive())
                {
                    return 1;
                }
                long left = deadline == long.MaxValue ? Timeout.Infinite : deadline - Environment.TickCount64;
                if (deadline != long.MaxValue && left <= 0)
                {
                    return -1;
                }
                wake.Wait(left > int.MaxValue ? int.MaxValue : (int)left);
            }
        }
        finally
        {
            a.RemoveWaker(wake);
            b.RemoveWaker(wake);
        }
    }

    /// <summary>
    /// Waits until a, b, or c has a signal and consumes it (Go: select on
    /// three channels, where a nil channel never fires). Returns 0, 1, or 2
    /// for the channel, or -1 on timeout. Earlier channels win ties. A
    /// negative timeoutNs waits forever.
    /// </summary>
    public static int ReceiveAny3(Notification? a, Notification? b, Notification? c, long timeoutNs)
    {
        using var wake = new ManualResetEventSlim(false);
        a?.AddWaker(wake);
        b?.AddWaker(wake);
        c?.AddWaker(wake);
        try
        {
            long deadline = timeoutNs < 0 ? long.MaxValue : Environment.TickCount64 + timeoutNs / 1_000_000;
            while (true)
            {
                wake.Reset();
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
                long left = deadline == long.MaxValue ? Timeout.Infinite : deadline - Environment.TickCount64;
                if (deadline != long.MaxValue && left <= 0)
                {
                    return -1;
                }
                wake.Wait(left > int.MaxValue ? int.MaxValue : (int)left);
            }
        }
        finally
        {
            a?.RemoveWaker(wake);
            b?.RemoveWaker(wake);
            c?.RemoveWaker(wake);
        }
    }

    private void AddWaker(ManualResetEventSlim w)
    {
        lock (_mu)
        {
            (_wakers ??= []).Add(w);
        }
    }

    private void RemoveWaker(ManualResetEventSlim w)
    {
        lock (_mu)
        {
            _wakers!.Remove(w);
        }
    }
}
