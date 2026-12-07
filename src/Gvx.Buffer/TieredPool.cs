// Replaces the sync.Pool instances of pkg/buffer (chunk.go chunkPools,
// view.go viewPool).
//
// Go's sync.Pool keeps a private slot and a lock-free shared chain per P and
// drops everything across two GC cycles. This pool keeps a bounded stack per
// thread and a bounded shared stack behind a lock. A thread moves half of its
// stack to the shared stack when it fills, and takes a batch when it empties,
// so the lock is taken at most once per batch. Objects past both bounds go to
// the garbage collector.

using System.Runtime.CompilerServices;

namespace Gvx;

/// <summary>A bounded two-tier object pool: thread-local stacks over a shared stack.</summary>
internal sealed class TieredPool<T>
    where T : class
{
    /// <summary>Upper bound on pool instances per element type.</summary>
    private const int MaxInstances = 16;

    private static int s_instances;

    [ThreadStatic]
    private static LocalStack[]? t_stacks;

    private readonly int _id;
    private readonly int _localCapacity;
    private readonly Lock _lock = new();
    private readonly T?[] _shared;
    private int _sharedCount;

    /// <summary>Creates a pool holding up to localCapacity objects per thread and sharedCapacity in total besides.</summary>
    public TieredPool(int localCapacity, int sharedCapacity)
    {
        _id = Interlocked.Increment(ref s_instances) - 1;
        if (_id >= MaxInstances)
        {
            throw new InvalidOperationException("too many pools for one element type");
        }
        _localCapacity = Math.Max(2, localCapacity);
        _shared = new T?[Math.Max(_localCapacity, sharedCapacity)];
    }

    private struct LocalStack
    {
        public T?[] Items;
        public int Count;
    }

    /// <summary>Returns a pooled object, or null when the pool is empty.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public T? Get()
    {
        LocalStack[]? stacks = t_stacks;
        if (stacks is not null)
        {
            ref LocalStack s = ref stacks[_id];
            int n = s.Count - 1;
            T?[]? items = s.Items;
            if (items is not null && (uint)n < (uint)items.Length)
            {
                T? item = items[n];
                items[n] = null;
                s.Count = n;
                return item;
            }
        }
        return GetSlow();
    }

    /// <summary>Returns item to the pool; drops it when both tiers are full.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Put(T item)
    {
        LocalStack[]? stacks = t_stacks;
        if (stacks is not null)
        {
            ref LocalStack s = ref stacks[_id];
            int n = s.Count;
            T?[]? items = s.Items;
            if (items is not null && (uint)n < (uint)items.Length)
            {
                items[n] = item;
                s.Count = n + 1;
                return;
            }
        }
        PutSlow(item);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private T? GetSlow()
    {
        ref LocalStack s = ref Local();
        lock (_lock)
        {
            // Take up to half a local stack so the next Gets stay local.
            int take = Math.Min(_sharedCount, _localCapacity / 2);
            for (int i = 0; i < take; i++)
            {
                int k = --_sharedCount;
                s.Items[s.Count++] = _shared[k];
                _shared[k] = null;
            }
        }
        if (s.Count == 0)
        {
            return null;
        }
        int n = --s.Count;
        T? item = s.Items[n];
        s.Items[n] = null;
        return item;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void PutSlow(T item)
    {
        ref LocalStack s = ref Local();
        if (s.Count < s.Items.Length)
        {
            s.Items[s.Count++] = item;
            return;
        }
        lock (_lock)
        {
            // Move the older half of the local stack to the shared tier.
            int move = Math.Min(_shared.Length - _sharedCount, s.Count / 2);
            for (int i = 0; i < move; i++)
            {
                _shared[_sharedCount++] = s.Items[i];
            }
            if (move > 0)
            {
                Array.Copy(s.Items, move, s.Items, 0, s.Count - move);
                Array.Clear(s.Items, s.Count - move, move);
                s.Count -= move;
            }
        }
        if (s.Count < s.Items.Length)
        {
            s.Items[s.Count++] = item;
        }
    }

    private ref LocalStack Local()
    {
        LocalStack[] stacks = t_stacks ??= new LocalStack[MaxInstances];
        ref LocalStack s = ref stacks[_id];
        s.Items ??= new T?[_localCapacity];
        return ref s;
    }

    /// <summary>Number of objects held by the calling thread and the shared tier (tests only).</summary>
    internal int CountForTesting()
    {
        LocalStack[]? stacks = t_stacks;
        int local = stacks is null ? 0 : stacks[_id].Count;
        lock (_lock)
        {
            return local + _sharedCount;
        }
    }
}
