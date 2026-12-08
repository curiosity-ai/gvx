// Replacement for runtime.gopark and runtime.goready, which pkg/sync
// (runtime_unsafe.go) and pkg/sleep reach through go:linkname. A thread parks
// on its own Parker; a waker that obtained the Parker unparks it.

using System.Diagnostics;

namespace Gvx.Sync;

/// <summary>
/// A per-thread park and unpark permit (Go: a parked G). Unpark before Park
/// leaves a permit, so Park returns at once. That replaces the commit
/// callback of gopark: a waker that takes the Parker out of a shared word
/// may unpark it before the owner has parked.
/// </summary>
/// <remarks>
/// Go wakes a parked goroutine by putting it on a run queue, where a spinning
/// M often picks it up without a system call. A parked thread needs a kernel
/// wakeup, so Park spins for a short time before it blocks. A wake that
/// arrives within the budget costs no kernel round trip and no scheduling
/// latency. The budget covers a guest pipe round trip (about 20 to 30 us
/// under systrap); a 20 us budget expired just before most pipe wakeups, so
/// each one paid a futex wake and a reschedule.
/// </remarks>
internal sealed class Parker
{
    // Go stores preparingG (1) where a G pointer goes while a waiter prepares.
    internal static readonly Parker Preparing = new();

    [ThreadStatic]
    private static Parker? t_current;

    [ThreadStatic]
    private static Parker? t_notify;

    private const int Empty = 0;
    private const int Permit = 1;
    private const int Parked = -1;

    // The spin budget before blocking, in nanoseconds.
    private const long SpinNs = 50_000;

    // Checks of the permit between clock reads.
    private const int ChecksPerClockRead = 16;

    private static readonly long s_spinTicks = Math.Max(1, (long)((double)SpinNs * Stopwatch.Frequency / 1e9));

    private static readonly bool s_canSpin = Environment.ProcessorCount > 1;

    // At most half the processors spin at once, as Go bounds its spinning
    // Ms: when more threads block than there are idle processors, spinning
    // only takes time from the threads that would wake them.
    private static readonly int s_maxSpinners = Math.Max(1, Environment.ProcessorCount / 2);

    private static int s_spinners;

    private int _state;

    /// <summary>The calling thread's Parker.</summary>
    internal static Parker Current => t_current ??= new Parker();

    /// <summary>
    /// The calling thread's Parker for Notification waits. It is separate
    /// from Current because a late Unpark from a Notification the thread no
    /// longer waits on leaves a stale permit, and only callers that recheck
    /// their condition in a loop may see one.
    /// </summary>
    internal static Parker CurrentForNotification => t_notify ??= new Parker();

    /// <summary>
    /// Blocks until Unpark is called, or returns at once if a permit is
    /// pending. Only the owning thread may call Park.
    /// </summary>
    internal void Park() => Park(Timeout.Infinite);

    /// <summary>
    /// Blocks until Unpark is called or timeoutMs passes (Timeout.Infinite
    /// for no limit). Returns false on timeout.
    /// </summary>
    internal bool Park(int timeoutMs)
    {
        if (Interlocked.Exchange(ref _state, Empty) == Permit)
        {
            return true;
        }
        if (timeoutMs != 0 && s_canSpin && Spin())
        {
            return true;
        }
        return ParkSlow(timeoutMs);
    }

    // Spins for up to the budget unless enough threads spin already; true
    // if a permit arrived and was consumed.
    private bool Spin()
    {
        if (Volatile.Read(ref s_spinners) >= s_maxSpinners)
        {
            return false;
        }
        if (Interlocked.Increment(ref s_spinners) > s_maxSpinners)
        {
            Interlocked.Decrement(ref s_spinners);
            return false;
        }
        try
        {
            return SpinBudget();
        }
        finally
        {
            Interlocked.Decrement(ref s_spinners);
        }
    }

    private bool SpinBudget()
    {
        long start = Stopwatch.GetTimestamp();
        while (true)
        {
            for (int i = 0; i < ChecksPerClockRead; i++)
            {
                if (Volatile.Read(ref _state) == Permit)
                {
                    // Only Unpark writes besides the owner, and it only stores
                    // Permit, so a concurrent second permit merges with this one.
                    Volatile.Write(ref _state, Empty);
                    return true;
                }
                Thread.SpinWait(1);
            }
            if (Stopwatch.GetTimestamp() - start > s_spinTicks)
            {
                return false;
            }
        }
    }

    private bool ParkSlow(int timeoutMs)
    {
        long deadline = timeoutMs < 0 ? long.MaxValue : Environment.TickCount64 + timeoutMs;
        lock (this)
        {
            if (Interlocked.CompareExchange(ref _state, Parked, Empty) == Permit)
            {
                _state = Empty;
                return true;
            }
            while (Volatile.Read(ref _state) == Parked)
            {
                if (deadline == long.MaxValue)
                {
                    Monitor.Wait(this);
                    continue;
                }
                long left = deadline - Environment.TickCount64;
                if (left <= 0)
                {
                    // Withdraw; a racing Unpark may have left a permit.
                    return Interlocked.Exchange(ref _state, Empty) == Permit;
                }
                Monitor.Wait(this, left > int.MaxValue ? int.MaxValue : (int)left);
            }
            _state = Empty;
            return true;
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
