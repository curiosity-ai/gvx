// Replacement for runtime.gopark and runtime.goready, which pkg/sync
// (runtime_unsafe.go) and pkg/sleep reach through go:linkname. A thread parks
// on its own Parker; a waker that obtained the Parker unparks it.

using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Gvx.Sync;

/// <summary>
/// A host wait on a 32-bit word (a futex), installed by host glue through
/// <see cref="ParkerHost.Install"/>. Gvx.Base has no host calls of its own.
/// </summary>
public interface IParkWord
{
    /// <summary>
    /// Blocks while the word at addr holds expected, until a wake, a spurious
    /// return, or timeoutNs nanoseconds (negative means no limit).
    /// </summary>
    void Wait(nint addr, int expected, long timeoutNs);

    /// <summary>Wakes one thread waiting on the word at addr.</summary>
    void Wake(nint addr);
}

/// <summary>Installs the host wait that Parkers use to block.</summary>
public static class ParkerHost
{
    internal static IParkWord? Word;

    /// <summary>
    /// Makes Parkers created from now on block on the host word instead of a
    /// monitor. A monitor wakeup takes several kernel round trips: the waker
    /// signals a condition variable while it holds the monitor, and the woken
    /// thread then contends for the monitor.
    /// </summary>
    public static void Install(IParkWord word) => Word ??= word;
}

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
/// each one paid a futex wake and a reschedule. A parked thread blocks on a
/// futex when the host glue installed one (<see cref="ParkerHost"/>), so a
/// wake costs one system call on each side.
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

    // The state word. With a host word it lives in a pinned array so that
    // its address is stable for the futex.
    private readonly int[] _cell;
    private readonly IParkWord? _word;
    private readonly nint _addr;

    internal Parker()
    {
        _word = ParkerHost.Word;
        if (_word is null)
        {
            _cell = new int[1];
        }
        else
        {
            _cell = GC.AllocateArray<int>(1, pinned: true);
            _addr = Marshal.UnsafeAddrOfPinnedArrayElement(_cell, 0);
        }
    }

    private ref int State => ref _cell[0];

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
    /// Blocks until Unpark is called, without the spin of Park. For waits
    /// that another thread already spins for, as the systrap dispatcher
    /// does for the contexts it watches.
    /// </summary>
    internal void ParkNoSpin()
    {
        if (Interlocked.Exchange(ref State, Empty) == Permit)
        {
            return;
        }
        if (_word is null)
        {
            ParkSlow(Timeout.Infinite);
        }
        else
        {
            ParkWord(Timeout.Infinite);
        }
    }

    /// <summary>
    /// Blocks until Unpark is called or timeoutMs passes (Timeout.Infinite
    /// for no limit). Returns false on timeout.
    /// </summary>
    internal bool Park(int timeoutMs)
    {
        if (Interlocked.Exchange(ref State, Empty) == Permit)
        {
            return true;
        }
        if (timeoutMs != 0 && s_canSpin && Spin())
        {
            return true;
        }
        return _word is null ? ParkSlow(timeoutMs) : ParkWord(timeoutMs);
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
                if (Volatile.Read(ref State) == Permit)
                {
                    // Only Unpark writes besides the owner, and it only stores
                    // Permit, so a concurrent second permit merges with this one.
                    Volatile.Write(ref State, Empty);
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

    // Blocks on the host word: Unpark stores Permit and wakes the word only
    // when it replaced Parked.
    private bool ParkWord(int timeoutMs)
    {
        if (Interlocked.CompareExchange(ref State, Parked, Empty) == Permit)
        {
            Volatile.Write(ref State, Empty);
            return true;
        }
        long deadline = timeoutMs < 0 ? long.MaxValue : Stopwatch.GetTimestamp() + (long)(timeoutMs * (Stopwatch.Frequency / 1000.0));
        while (Volatile.Read(ref State) == Parked)
        {
            long timeoutNs = -1;
            if (deadline != long.MaxValue)
            {
                long left = deadline - Stopwatch.GetTimestamp();
                if (left <= 0)
                {
                    // Withdraw; a racing Unpark may have left a permit.
                    return Interlocked.Exchange(ref State, Empty) == Permit;
                }
                timeoutNs = (long)(left * (1e9 / Stopwatch.Frequency));
            }
            _word!.Wait(_addr, Parked, timeoutNs);
        }
        Volatile.Write(ref State, Empty);
        return true;
    }

    private bool ParkSlow(int timeoutMs)
    {
        long deadline = timeoutMs < 0 ? long.MaxValue : Environment.TickCount64 + timeoutMs;
        lock (this)
        {
            if (Interlocked.CompareExchange(ref State, Parked, Empty) == Permit)
            {
                State = Empty;
                return true;
            }
            while (Volatile.Read(ref State) == Parked)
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
                    return Interlocked.Exchange(ref State, Empty) == Permit;
                }
                Monitor.Wait(this, left > int.MaxValue ? int.MaxValue : (int)left);
            }
            State = Empty;
            return true;
        }
    }

    /// <summary>Wakes the owner, or leaves a permit for its next Park.</summary>
    internal void Unpark()
    {
        if (Interlocked.Exchange(ref State, Permit) == Parked)
        {
            if (_word is not null)
            {
                _word.Wake(_addr);
                return;
            }
            lock (this)
            {
                Monitor.Pulse(this);
            }
        }
    }
}
