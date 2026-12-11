// Port of pkg/pool/pool.go: a trivial integer allocator.

namespace Gvx;

/// <summary>Allocates integers in [Start, Limit) and reuses returned ones, most recent first.</summary>
public sealed class Pool
{
    private readonly Lock _mu = new();
    private readonly List<ulong> _cache = [];
    private ulong _start;

    /// <summary>The next fresh value. Set it before publishing the pool.</summary>
    public ulong Start
    {
        get
        {
            lock (_mu)
            {
                return _start;
            }
        }
        init => _start = value;
    }

    /// <summary>The exclusive upper limit, fixed before publishing the pool.</summary>
    public ulong Limit { get; init; }

    /// <summary>Takes a value from the pool (Go <c>Get</c>). Returns false when the pool is exhausted.</summary>
    public bool TryGet(out ulong v)
    {
        lock (_mu)
        {
            if (_cache.Count > 0)
            {
                v = _cache[^1];
                _cache.RemoveAt(_cache.Count - 1);
                return true;
            }
            if (_start == Limit)
            {
                v = 0;
                return false;
            }
            v = _start++;
            return true;
        }
    }

    /// <summary>Returns a value to the pool.</summary>
    public void Put(ulong v)
    {
        lock (_mu)
        {
            _cache.Add(v);
        }
    }
}
