// Go concurrency helpers that pkg/netbackend's forwarders use: a WaitGroup,
// counting semaphores built from buffered channels, and goroutines as
// background threads.

namespace Gvx.Netbackend;

/// <summary>sync.WaitGroup.</summary>
internal sealed class WaitGroup
{
    private readonly object _mu = new();
    private int _count;

    public void Add(int n)
    {
        lock (_mu)
        {
            _count += n;
            if (_count < 0)
            {
                throw new InvalidOperationException("sync: negative WaitGroup counter");
            }
            if (_count == 0)
            {
                Monitor.PulseAll(_mu);
            }
        }
    }

    public void Done() => Add(-1);

    public void Wait()
    {
        lock (_mu)
        {
            while (_count != 0)
            {
                Monitor.Wait(_mu);
            }
        }
    }
}

/// <summary>A counting semaphore (a buffered chan struct{} used with tryAcquire and releaseSlot).</summary>
internal sealed class SlotSemaphore(int capacity)
{
    private int _used;

    /// <summary>The capacity of the channel.</summary>
    public int Size { get; } = capacity;

    /// <summary>tryAcquire: takes one slot without waiting. A null semaphore has no limit.</summary>
    public static bool TryAcquire(SlotSemaphore? s)
    {
        if (s is null)
        {
            return true;
        }
        while (true)
        {
            int used = Volatile.Read(ref s._used);
            if (used >= s.Size)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref s._used, used + 1, used) == used)
            {
                return true;
            }
        }
    }

    /// <summary>The count of taken slots (len of the channel).</summary>
    public int Used => Volatile.Read(ref _used);

    /// <summary>releaseSlot: returns a slot that TryAcquire took.</summary>
    public static void Release(SlotSemaphore? s)
    {
        if (s is not null)
        {
            Interlocked.Decrement(ref s._used);
        }
    }
}

/// <summary>Goroutines.</summary>
internal static class Go
{
    // Relay threads block in socket calls; a small stack keeps thousands of them cheap.
    private const int StackSize = 256 << 10;

    /// <summary>Runs fn on a new background thread (go fn()).</summary>
    public static void Run(Action fn, string name = "netbe")
    {
        var t = new Thread(() => fn(), StackSize) { IsBackground = true, Name = name };
        t.UnsafeStart();
    }

    /// <summary>spawnTracked: runs fn on a tracked thread unless closed reports true.</summary>
    public static bool SpawnTracked(Lock mu, Func<bool> closed, WaitGroup wg, Action fn, string name = "netbe")
    {
        lock (mu)
        {
            if (closed())
            {
                return false;
            }
            wg.Add(1);
        }
        Run(() =>
        {
            try
            {
                fn();
            }
            finally
            {
                wg.Done();
            }
        }, name);
        return true;
    }
}
