// Port of pkg/sync/rwmutex_unsafe.go: CrossGoroutineRWMutex and RWMutex.
//
// The race detector calls (RaceDisable, RaceAcquire, and friends) are
// dropped; .NET has no Go race detector. RWMutex adds only checklocks
// bookkeeping (noteLock, noteUnlock), which is off in release builds, so it
// forwards to CrossGoroutineRWMutex.

using System.Runtime.CompilerServices;

namespace Gvx.Sync;

/// <summary>
/// A reader/writer lock that any thread may unlock, with TryLock, TryRLock,
/// and DowngradeLock (Go: sync.CrossGoroutineRWMutex). The zero value is
/// unlocked. It must live in a field or local, never in a readonly field,
/// and must not be copied. Recursive read locking can deadlock: a blocked
/// Lock excludes new readers.
/// </summary>
public struct CrossGoroutineRWMutex
{
    private const int RwmutexMaxReaders = 1 << 30;

    // w is held if there are pending writers.
    private CrossGoroutineMutex _w;
    private Sema _writerSem; // Writers wait here for completing readers.
    private Sema _readerSem; // Readers wait here for completing writers.
    private int _readerCount; // Number of pending readers.
    private int _readerWait; // Number of departing readers.

    /// <summary>Locks for reading without blocking. Reports whether it did.</summary>
    public bool TryRLock()
    {
        while (true)
        {
            int rc = Volatile.Read(ref _readerCount);
            if (rc < 0)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref _readerCount, rc + 1, rc) == rc)
            {
                return true;
            }
        }
    }

    /// <summary>Locks for reading, blocking while a writer holds or waits for the lock.</summary>
    public void RLock()
    {
        if (Interlocked.Increment(ref _readerCount) < 0)
        {
            // A writer is pending, wait for it.
            _readerSem.Acquire();
        }
    }

    /// <summary>Undoes one RLock. Throws if the lock is not read-locked, as Go panics.</summary>
    public void RUnlock()
    {
        int r = Interlocked.Decrement(ref _readerCount);
        if (r < 0)
        {
            RUnlockSlow(r);
        }
    }

    private void RUnlockSlow(int r)
    {
        if (r + 1 == 0 || r + 1 == -RwmutexMaxReaders)
        {
            Throw("RUnlock of unlocked RWMutex");
        }
        // A writer is pending. The last reader unblocks it.
        if (Interlocked.Decrement(ref _readerWait) == 0)
        {
            _writerSem.Release();
        }
    }

    /// <summary>Locks for writing without blocking. Reports whether it did.</summary>
    public bool TryLock()
    {
        // First, resolve competition with other writers.
        if (!_w.TryLock())
        {
            return false;
        }
        // Only proceed if there are no readers.
        if (Interlocked.CompareExchange(ref _readerCount, -RwmutexMaxReaders, 0) != 0)
        {
            _w.Unlock();
            return false;
        }
        return true;
    }

    /// <summary>Locks for writing, blocking until no reader or writer holds the lock.</summary>
    public void Lock()
    {
        // First, resolve competition with other writers.
        _w.Lock();
        // Announce to readers there is a pending writer.
        int r = Interlocked.Add(ref _readerCount, -RwmutexMaxReaders) + RwmutexMaxReaders;
        // Wait for active readers.
        if (r != 0 && Interlocked.Add(ref _readerWait, r) != 0)
        {
            _writerSem.Acquire();
        }
    }

    /// <summary>Unlocks for writing. Throws if the lock is not write-locked, as Go panics.</summary>
    public void Unlock()
    {
        // Announce to readers there is no active writer.
        int r = Interlocked.Add(ref _readerCount, RwmutexMaxReaders);
        if (r >= RwmutexMaxReaders)
        {
            Throw("Unlock of unlocked RWMutex");
        }
        // Unblock blocked readers, if any.
        if (r > 0)
        {
            _readerSem.Release(r);
        }
        // Allow other writers to proceed.
        _w.Unlock();
    }

    /// <summary>Atomically turns a write lock into a read lock.</summary>
    public void DowngradeLock()
    {
        // Announce to readers there is no active writer and one more reader.
        int r = Interlocked.Add(ref _readerCount, RwmutexMaxReaders + 1);
        if (r >= RwmutexMaxReaders + 1)
        {
            Throw("DowngradeLock of unlocked RWMutex");
        }
        // Unblock blocked readers, if any. r counts this thread too.
        if (r > 1)
        {
            _readerSem.Release(r - 1);
        }
        // Let other writers reach _w.Lock. They still wait on _writerSem
        // while this reader exists, so the downgrade is atomic.
        _w.Unlock();
    }

    /// <summary>The reader count, for tests.</summary>
    internal int ReaderCount => Volatile.Read(ref _readerCount);

    /// <summary>The departing reader count, for tests.</summary>
    internal int ReaderWait => Volatile.Read(ref _readerWait);

    /// <summary>Whether the writer mutex is held, for tests.</summary>
    internal bool WriterLocked => _w.IsLocked;

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Throw(string msg) => throw new SynchronizationLockException(msg);
}

/// <summary>
/// A reader/writer lock (Go: sync.RWMutex). Go requires the locking
/// goroutine to unlock it, but enforces that only in checklocks builds; the
/// port behaves exactly like <see cref="CrossGoroutineRWMutex"/>.
/// </summary>
public struct RWMutex
{
    private CrossGoroutineRWMutex _m;

    /// <inheritdoc cref="CrossGoroutineRWMutex.TryRLock"/>
    public bool TryRLock() => _m.TryRLock();

    /// <inheritdoc cref="CrossGoroutineRWMutex.RLock"/>
    public void RLock() => _m.RLock();

    /// <inheritdoc cref="CrossGoroutineRWMutex.RUnlock"/>
    public void RUnlock() => _m.RUnlock();

    /// <inheritdoc cref="CrossGoroutineRWMutex.TryLock"/>
    public bool TryLock() => _m.TryLock();

    /// <inheritdoc cref="CrossGoroutineRWMutex.Lock"/>
    public void Lock() => _m.Lock();

    /// <inheritdoc cref="CrossGoroutineRWMutex.Unlock"/>
    public void Unlock() => _m.Unlock();

    /// <inheritdoc cref="CrossGoroutineRWMutex.DowngradeLock"/>
    public void DowngradeLock() => _m.DowngradeLock();
}
