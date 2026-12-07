namespace Gvx.Tests;

/// <summary>Allocation measurement that tolerates one-off JIT tiering allocations.</summary>
internal static class Alloc
{
    /// <summary>
    /// Returns the fewest bytes the current thread allocated running body,
    /// over up to five attempts. Tiered compilation can allocate once while a
    /// method is recompiled; a real per-call allocation shows in every attempt.
    /// </summary>
    public static long Min(Action body)
    {
        body();
        long best = long.MaxValue;
        for (int attempt = 0; attempt < 5 && best != 0; attempt++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            body();
            best = Math.Min(best, GC.GetAllocatedBytesForCurrentThread() - before);
        }
        return best;
    }
}
