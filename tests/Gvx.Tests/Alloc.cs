namespace Gvx.Tests;

/// <summary>
/// Allocation measurement for hot-path tests. Every allocation test must go
/// through these helpers: each warms the body up once, then keeps the fewest
/// bytes over up to five windows. A real per-call allocation shows in every
/// window. One window can still see one-off work: a pool refill, a lazy
/// initializer, or a slow path that a loaded host triggers.
/// </summary>
/// <remarks>
/// The counter itself is exact only without background GC. A background GC
/// voids every thread's allocation context at the end of its mark phase
/// (gc.cpp, repair_allocation_contexts(FALSE)) without subtracting the unused
/// remainder, so the counter jumps by up to one allocation quantum. The test
/// project sets ConcurrentGarbageCollection to false for that reason.
/// </remarks>
internal static class Alloc
{
    /// <summary>The number of windows measured after the warm-up call.</summary>
    public const int Windows = 5;

    /// <summary>Bytes the current thread has allocated so far.</summary>
    public static long Now => GC.GetAllocatedBytesForCurrentThread();

    /// <summary>
    /// Returns the fewest bytes the current thread allocated running body,
    /// over up to five windows after one warm-up call.
    /// </summary>
    public static long Min(Action body)
    {
        body();
        long best = long.MaxValue;
        for (int window = 0; window < Windows && best != 0; window++)
        {
            long before = Now;
            body();
            best = Math.Min(best, Now - before);
        }
        return best;
    }

    /// <summary>
    /// Min for bodies that need a span or other ref struct: state is passed
    /// to body on every call, so the lambda does not capture it.
    /// </summary>
    public static long Min<TState>(TState state, Action<TState> body)
        where TState : allows ref struct
    {
        body(state);
        long best = long.MaxValue;
        for (int window = 0; window < Windows && best != 0; window++)
        {
            long before = Now;
            body(state);
            best = Math.Min(best, Now - before);
        }
        return best;
    }

    /// <summary>
    /// Runs window once to warm up, then up to five more times, and returns
    /// the smallest value it reported. Use it when a window measures only part
    /// of its work (with <see cref="Now"/> or <see cref="Bytes"/>) or needs
    /// per-window setup outside the measured region.
    /// </summary>
    public static long MinWindows(Func<long> window)
    {
        window();
        long best = long.MaxValue;
        for (int i = 0; i < Windows && best != 0; i++)
        {
            best = Math.Min(best, window());
        }
        return best;
    }

    /// <summary>
    /// MinWindows for a window that measures two regions. Each region keeps its
    /// own minimum; windows stop once both are zero.
    /// </summary>
    public static (long First, long Second) MinWindows(Func<(long First, long Second)> window)
    {
        window();
        long first = long.MaxValue, second = long.MaxValue;
        for (int i = 0; i < Windows && (first != 0 || second != 0); i++)
        {
            (long a, long b) = window();
            first = Math.Min(first, a);
            second = Math.Min(second, b);
        }
        return (first, second);
    }

    /// <summary>Bytes the current thread allocated running body once (no warm-up, no retry); for use inside a MinWindows window.</summary>
    public static long Bytes(Action body)
    {
        long before = Now;
        body();
        return Now - before;
    }
}
