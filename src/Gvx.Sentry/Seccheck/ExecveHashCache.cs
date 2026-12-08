// Port of pkg/sentry/seccheck/execve_hash_cache.go: a bounded LRU cache of
// executable digests keyed by file identity.

namespace Gvx.Sentry.Seccheck;

/// <summary>The filesystem attributes that identify a cached binary hash.</summary>
public readonly record struct ExecveKey(ulong MountID, ulong Ino, ulong Size, long MtimeSec, uint MtimeNsec);

/// <summary>Cached digests of an executable. Null means none (Go nil slice).</summary>
public struct ExecveHashes
{
    public byte[]? SHA256;
    public byte[]? SHA1;
}

/// <summary>The hash algorithms a session enabled.</summary>
public struct ExecveHashOptions
{
    public bool SHA256;
    public bool SHA1;
}

/// <summary>A thread-safe bounded LRU cache from binary keys to digests.</summary>
public sealed class ExecveHashCache
{
    /// <summary>The default maximum capacity of a per-session cache.</summary>
    public const long DefaultCapacity = 512;

    private readonly Lock _mu = new();
    private readonly long _capacity;
    private readonly ExecveHashOptions _opts;
    private readonly Dictionary<ExecveKey, LinkedListNode<(ExecveKey Key, ExecveHashes Hashes)>> _entries = [];
    private readonly LinkedList<(ExecveKey Key, ExecveHashes Hashes)> _lru = new();

    /// <summary>NewExecveHashCache. A negative capacity is clamped to zero.</summary>
    public ExecveHashCache(long capacity, ExecveHashOptions opts)
    {
        if (capacity < 0)
        {
            Log.Warningf($"ExecveHashCache capacity {capacity} is negative; clamping to 0");
            capacity = 0;
        }
        _capacity = capacity;
        _opts = opts;
    }

    /// <summary>The hash algorithms enabled for this cache.</summary>
    public ExecveHashOptions Opts() => _opts;

    /// <summary>The maximum capacity of the cache.</summary>
    public long Capacity() => _capacity;

    // append([]byte(nil), b...) yields nil for an empty slice.
    private static byte[]? Copy(byte[]? b) => b is null || b.Length == 0 ? null : (byte[])b.Clone();

    /// <summary>Returns copies of the cached digests for key, if present.</summary>
    public bool Lookup(ExecveKey key, out ExecveHashes hashes)
    {
        lock (_mu)
        {
            hashes = default;
            if (_capacity <= 0)
            {
                return false;
            }
            if (_entries.TryGetValue(key, out var elem))
            {
                _lru.Remove(elem);
                _lru.AddFirst(elem);
                hashes = new ExecveHashes { SHA256 = Copy(elem.Value.Hashes.SHA256), SHA1 = Copy(elem.Value.Hashes.SHA1) };
                return true;
            }
            return false;
        }
    }

    /// <summary>
    /// Updates or inserts digests for key. Empty digests keep the old ones on
    /// update. Inserting at capacity evicts the least recently used entry.
    /// </summary>
    public void Add(ExecveKey key, ExecveHashes hashes)
    {
        lock (_mu)
        {
            if (_capacity <= 0)
            {
                return;
            }
            if (_entries.TryGetValue(key, out var elem))
            {
                ExecveHashes h = elem.Value.Hashes;
                if (hashes.SHA256 is { Length: > 0 })
                {
                    h.SHA256 = Copy(hashes.SHA256);
                }
                if (hashes.SHA1 is { Length: > 0 })
                {
                    h.SHA1 = Copy(hashes.SHA1);
                }
                elem.Value = (key, h);
                _lru.Remove(elem);
                _lru.AddFirst(elem);
                return;
            }
            if (_lru.Count >= _capacity)
            {
                var back = _lru.Last;
                if (back is not null)
                {
                    _lru.RemoveLast();
                    _entries.Remove(back.Value.Key);
                }
            }
            var node = _lru.AddFirst((key, new ExecveHashes { SHA256 = Copy(hashes.SHA256), SHA1 = Copy(hashes.SHA1) }));
            _entries[key] = node;
        }
    }
}
