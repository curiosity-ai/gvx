// Replacement for runtime.gopark and runtime.goready, which pkg/sync
// (runtime_unsafe.go) and pkg/sleep reach through go:linkname. A thread parks
// on its own Parker; a waker that obtained the Parker unparks it.

namespace Gvx.Sync;

/// <summary>
/// A per-thread park and unpark permit (Go: a parked G). Unpark before Park
/// leaves a permit, so Park returns at once. That replaces the commit
/// callback of gopark: a waker that takes the Parker out of a shared word
/// may unpark it before the owner has parked.
/// </summary>
internal sealed class Parker
{
    // Go stores preparingG (1) where a G pointer goes while a waiter prepares.
    internal static readonly Parker Preparing = new();

    [ThreadStatic]
    private static Parker? t_current;

    private const int Empty = 0;
    private const int Permit = 1;
    private const int Parked = -1;

    // Spin iterations before blocking. A wake that arrives this soon costs no
    // kernel round trip, which matters for vCPU and dispatcher ping-pong.
    private const int SpinIterations = 20;

    private int _state;

    /// <summary>The calling thread's Parker.</summary>
    internal static Parker Current => t_current ??= new Parker();

    /// <summary>
    /// Blocks until Unpark is called, or returns at once if a permit is
    /// pending. Only the owning thread may call Park.
    /// </summary>
    internal void Park()
    {
        if (Interlocked.Exchange(ref _state, Empty) == Permit)
        {
            return;
        }
        SpinWait spin = default;
        for (int i = 0; i < SpinIterations; i++)
        {
            if (Volatile.Read(ref _state) == Permit)
            {
                Volatile.Write(ref _state, Empty);
                return;
            }
            spin.SpinOnce(sleep1Threshold: -1);
        }
        ParkSlow();
    }

    private void ParkSlow()
    {
        lock (this)
        {
            if (Interlocked.CompareExchange(ref _state, Parked, Empty) == Permit)
            {
                _state = Empty;
                return;
            }
            while (Volatile.Read(ref _state) == Parked)
            {
                Monitor.Wait(this);
            }
            _state = Empty;
        }
    }

    /// <summary>Wakes the owner, or leaves a permit for its next Park.</summary>
    internal void Unpark()
    {
        if (Interlocked.Exchange(ref _state, Permit) == Parked)
        {
            lock (this)
            {
                Monitor.Pulse(this);
            }
        }
    }
}
