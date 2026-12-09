// Port of StatCounter, MultiCounterStat, IntegralStatCounterMap, and
// MultiIntegralStatCounterMap (pkg/tcpip/tcpip.go). The stats structs are in
// Stats.Generated.cs.

using System.Globalization;
using System.Threading;

namespace Gvx.Tcpip;

/// <summary>A statistic counter, updated atomically (tcpip.StatCounter).</summary>
public sealed class StatCounter
{
    internal ulong _count;

    /// <summary>Adds one to the counter.</summary>
    public void Increment() => Interlocked.Increment(ref _count);

    /// <summary>Subtracts one from the counter (wrapping, as Go adds ^uint64(0)).</summary>
    public void Decrement() => Interlocked.Add(ref _count, ulong.MaxValue);

    /// <summary>The current value.</summary>
    public ulong Value() => Volatile.Read(ref _count);

    /// <summary>Adds v to the counter.</summary>
    public void IncrementBy(ulong v) => Interlocked.Add(ref _count, v);

    public override string ToString() => Value().ToString(CultureInfo.InvariantCulture);
}

/// <summary>Updates two counters at once (tcpip.MultiCounterStat).</summary>
public struct MultiCounterStat
{
    internal StatCounter _a;
    internal StatCounter _b;

    /// <summary>Points the two counters at a and b.</summary>
    public void Init(StatCounter a, StatCounter b)
    {
        _a = a;
        _b = b;
    }

    /// <summary>Adds one to both counters.</summary>
    public readonly void Increment()
    {
        _a.Increment();
        _b.Increment();
    }

    /// <summary>Adds v to both counters.</summary>
    public readonly void IncrementBy(ulong v)
    {
        _a.IncrementBy(v);
        _b.IncrementBy(v);
    }
}

/// <summary>A map of counters keyed by integers, safe for concurrent use (tcpip.IntegralStatCounterMap).</summary>
public sealed class IntegralStatCounterMap
{
    internal readonly ReaderWriterLockSlim _mu = new(LockRecursionPolicy.NoRecursion);
    internal Dictionary<ulong, StatCounter> _counterMap = [];

    /// <summary>A new, initialized map.</summary>
    public static IntegralStatCounterMap New()
    {
        var m = new IntegralStatCounterMap();
        m.Init();
        return m;
    }

    /// <summary>The keys of the map, in no particular order.</summary>
    public ulong[] Keys()
    {
        _mu.EnterReadLock();
        try
        {
            return [.. _counterMap.Keys];
        }
        finally
        {
            _mu.ExitReadLock();
        }
    }

    /// <summary>Gets the counter for key.</summary>
    public bool Get(ulong key, out StatCounter? counter)
    {
        _mu.EnterReadLock();
        try
        {
            return _counterMap.TryGetValue(key, out counter);
        }
        finally
        {
            _mu.ExitReadLock();
        }
    }

    /// <summary>Resets the map.</summary>
    public void Init()
    {
        _mu.EnterWriteLock();
        try
        {
            _counterMap = [];
        }
        finally
        {
            _mu.ExitWriteLock();
        }
    }

    /// <summary>Increments the counter for key, creating it if needed.</summary>
    public void Increment(ulong key)
    {
        StatCounter? counter;
        _mu.EnterReadLock();
        try
        {
            _counterMap.TryGetValue(key, out counter);
        }
        finally
        {
            _mu.ExitReadLock();
        }
        if (counter is null)
        {
            _mu.EnterWriteLock();
            try
            {
                if (!_counterMap.TryGetValue(key, out counter))
                {
                    counter = new StatCounter();
                    _counterMap[key] = counter;
                }
            }
            finally
            {
                _mu.ExitWriteLock();
            }
        }
        counter.Increment();
    }
}

/// <summary>Updates two IntegralStatCounterMaps at once (tcpip.MultiIntegralStatCounterMap).</summary>
public struct MultiIntegralStatCounterMap
{
    internal IntegralStatCounterMap _a;
    internal IntegralStatCounterMap _b;

    /// <summary>Points the two maps at a and b.</summary>
    public void Init(IntegralStatCounterMap a, IntegralStatCounterMap b)
    {
        _a = a;
        _b = b;
    }

    /// <summary>Increments key in both maps.</summary>
    public readonly void Increment(ulong key)
    {
        _a.Increment(key);
        _b.Increment(key);
    }
}
