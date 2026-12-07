// Port of pkg/sync/mutex_unsafe.go (CrossGoroutineMutex) and the runtime
// semaphore (sync.runtime_Semacquire, runtime_Semrelease) it links to.
//
// pkg/sync.Mutex itself maps to System.Threading.Lock (CLAUDE.md section 3):
// it differs from CrossGoroutineMutex only in checklocks debug bookkeeping.

using System.Runtime.CompilerServices;

namespace Gvx.Sync;

/// <summary>
/// A counting semaphore whose zero value is ready (Go: a uint32 passed to
/// semacquire and semrelease). The wait object is created on first contention.
/// </summary>
internal struct Sema
{
    private SemaphoreSlim? _s;

    /// <summary>Waits for a count and takes it (Go: semacquire).</summary>
    public void Acquire() => Get().Wait();

    /// <summary>Adds n counts, waking up to n waiters (Go: n calls of semrelease).</summary>
    public void Release(int n = 1) => Get().Release(n);

    private SemaphoreSlim Get() => Volatile.Read(ref _s) ?? Create();

    [MethodImpl(MethodImplOptions.NoInlining)]
    private SemaphoreSlim Create()
    {
        var s = new SemaphoreSlim(0, int.MaxValue);
        SemaphoreSlim? prev = Interlocked.CompareExchange(ref _s, s, null);
        if (prev != null)
        {
            s.Dispose();
            return prev;
        }
        return s;
    }
}

/// <summary>
/// A mutual exclusion lock that any thread may unlock (Go:
/// sync.CrossGoroutineMutex). The zero value is unlocked. It must live in a
/// field or local, never in a readonly field, and must not be copied.
/// </summary>
public struct CrossGoroutineMutex
{
    private const int Unlocked = 0;
    private const int Locked = 1;
    private const int Contended = 2;
    private const int SpinIterations = 30;

    private int _state;
    private Sema _sema;

    /// <summary>Locks m, blocking until it is available.</summary>
    public void Lock()
    {
        if (Interlocked.CompareExchange(ref _state, Locked, Unlocked) != Unlocked)
        {
            LockSlow();
        }
    }

    private void LockSlow()
    {
        SpinWait spin = default;
        for (int i = 0; i < SpinIterations; i++)
        {
            spin.SpinOnce(sleep1Threshold: -1);
            if (Volatile.Read(ref _state) == Unlocked &&
                Interlocked.CompareExchange(ref _state, Locked, Unlocked) == Unlocked)
            {
                return;
            }
        }
        // Mark the lock contended so that Unlock releases the semaphore. A
        // surplus count only costs a waiter one extra loop.
        while (Interlocked.Exchange(ref _state, Contended) != Unlocked)
        {
            _sema.Acquire();
        }
    }

    /// <summary>
    /// Unlocks m. Go aborts the process with "sync: unlock of unlocked mutex"
    /// when m is unlocked; the port throws SynchronizationLockException.
    /// </summary>
    public void Unlock()
    {
        int prev = Interlocked.Exchange(ref _state, Unlocked);
        if (prev == Contended)
        {
            _sema.Release();
        }
        else if (prev == Unlocked)
        {
            ThrowUnlockOfUnlocked();
        }
    }

    /// <summary>Tries to lock m without blocking. Reports whether it did.</summary>
    public bool TryLock() => Interlocked.CompareExchange(ref _state, Locked, Unlocked) == Unlocked;

    /// <summary>Reports whether m is locked (for tests).</summary>
    internal bool IsLocked => Volatile.Read(ref _state) != Unlocked;

    private static void ThrowUnlockOfUnlocked() =>
        throw new SynchronizationLockException("sync: unlock of unlocked mutex");
}
