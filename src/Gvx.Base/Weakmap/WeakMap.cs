// Port of internal/weakmap/weakmap.go.
//
// Go keys a map by weak.Pointer and removes entries with runtime.AddCleanup.
// The port stores entries in a ConditionalWeakTable, which drops an entry when
// its key dies. Each entry has a finalizer that plays the role of the cleanup
// and keeps Len exact; Delete and Update suppress it.

using System.Runtime.CompilerServices;
using Gvx.Sync;

namespace Gvx.Internal.Weakmap;

/// <summary>
/// A map whose keys are held weakly (weakmap.Map). An entry disappears once
/// its key is garbage collected. Safe for concurrent use.
/// </summary>
public sealed class Map<TKey, TValue>
    where TKey : class
{
    private RWMutex _mu;
    private readonly ConditionalWeakTable<TKey, Entry> _entries = [];
    private long _count;

    /// <summary>The number of live entries.</summary>
    public long Len() => Volatile.Read(ref _count);

    /// <summary>Returns the value stored for key.</summary>
    public bool Load(TKey? key, out TValue value)
    {
        value = default!;
        if (key is null || Volatile.Read(ref _count) == 0)
        {
            return false;
        }
        _mu.RLock();
        bool ok = _entries.TryGetValue(key, out Entry? e);
        _mu.RUnlock();
        if (!ok)
        {
            return false;
        }
        value = e!.Value;
        return true;
    }

    /// <summary>Stores value for key, replacing any previous value. A null key is ignored.</summary>
    public void Store(TKey? key, TValue value)
    {
        if (key is null)
        {
            return;
        }
        _mu.Lock();
        try
        {
            StoreLocked(key, value);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>
    /// Returns the existing value for key, or stores and returns init().
    /// loaded reports whether the value existed. A null key returns init() without storing.
    /// </summary>
    public TValue LoadOrStore(TKey? key, Func<TValue>? init, out bool loaded)
    {
        loaded = false;
        if (key is null)
        {
            return init is not null ? init() : default!;
        }
        if (Volatile.Read(ref _count) > 0)
        {
            _mu.RLock();
            bool ok = _entries.TryGetValue(key, out Entry? e);
            _mu.RUnlock();
            if (ok)
            {
                loaded = true;
                return e!.Value;
            }
        }
        _mu.Lock();
        try
        {
            if (_entries.TryGetValue(key, out Entry? e))
            {
                loaded = true;
                return e.Value;
            }
            TValue val = init!();
            StoreLocked(key, val);
            return val;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>
    /// Replaces the entry for key with fn(old, exists). When fn returns keep
    /// false, the entry is removed.
    /// </summary>
    public void Update(TKey? key, Func<TValue, bool, (TValue NewVal, bool Keep)> fn)
    {
        if (key is null)
        {
            return;
        }
        _mu.Lock();
        try
        {
            bool exists = _entries.TryGetValue(key, out Entry? old);
            (TValue newVal, bool keep) = fn(exists ? old!.Value : default!, exists);
            if (!keep)
            {
                if (exists)
                {
                    RemoveLocked(key, old!);
                }
                return;
            }
            StoreLocked(key, newVal);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Removes key and returns its value.</summary>
    public bool Delete(TKey? key, out TValue value)
    {
        value = default!;
        if (key is null || Volatile.Read(ref _count) == 0)
        {
            return false;
        }
        _mu.Lock();
        try
        {
            if (!_entries.TryGetValue(key, out Entry? e))
            {
                return false;
            }
            RemoveLocked(key, e);
            value = e.Value;
            return true;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private void StoreLocked(TKey key, TValue value)
    {
        if (_entries.TryGetValue(key, out Entry? existing))
        {
            existing.Value = value;
            return;
        }
        _entries.Add(key, new Entry(this, value));
        Interlocked.Increment(ref _count);
    }

    private void RemoveLocked(TKey key, Entry e)
    {
        GC.SuppressFinalize(e);
        _entries.Remove(key);
        Interlocked.Decrement(ref _count);
    }

    /// <summary>Runs when a dead key's entry is collected (Go cleanupEntry).</summary>
    private void Cleanup() => Interlocked.Decrement(ref _count);

    private sealed class Entry(Map<TKey, TValue> owner, TValue value)
    {
        public TValue Value = value;

        ~Entry() => owner.Cleanup();
    }
}
