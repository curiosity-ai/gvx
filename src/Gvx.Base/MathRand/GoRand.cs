// Port of the Rand methods of Go's math/rand (rand.go), over a pluggable
// Source. The methods derive values from Source.Int63 exactly as Go does, so
// a deterministic source yields Go's sequence.
//
// NewSource is not Go's additive lagged Fibonacci generator: it wraps
// System.Random. Seeded sequences therefore differ from Go; inject a Source
// where exact values matter. See docs/port/divergences.md.

namespace Gvx.MathRand;

/// <summary>A source of uniformly distributed 63-bit values (math/rand.Source).</summary>
public interface ISource
{
    long Int63();

    void Seed(long seed);
}

/// <summary>A source that also yields 64-bit values (math/rand.Source64).</summary>
public interface ISource64 : ISource
{
    ulong Uint64();
}

/// <summary>A thread-safe source over System.Random (stands in for rand.NewSource).</summary>
public sealed class SystemSource(long seed) : ISource64
{
    private readonly Lock _mu = new();
    private Random _r = new((int)seed ^ (int)(seed >> 32));

    public long Int63()
    {
        lock (_mu)
        {
            return _r.NextInt64() & long.MaxValue;
        }
    }

    public ulong Uint64()
    {
        lock (_mu)
        {
            return (ulong)_r.NextInt64(long.MinValue, long.MaxValue);
        }
    }

    public void Seed(long seed)
    {
        lock (_mu)
        {
            _r = new Random((int)seed ^ (int)(seed >> 32));
        }
    }
}

/// <summary>A source of random numbers (math/rand.Rand). Not safe for concurrent use unless the source is.</summary>
public sealed class GoRand(ISource src)
{
    private readonly ISource64? _s64 = src as ISource64;

    /// <summary>The underlying source.</summary>
    public ISource Source => src;

    /// <summary>Creates a Rand over a seeded <see cref="SystemSource"/> (rand.New(rand.NewSource(seed))).</summary>
    public static GoRand FromSeed(long seed) => new(new SystemSource(seed));

    public void Seed(long seed) => src.Seed(seed);

    public long Int63() => src.Int63();

    public uint Uint32() => (uint)(Int63() >> 31);

    public ulong Uint64() => _s64 is not null ? _s64.Uint64() : (ulong)Int63() >> 31 | (ulong)Int63() << 32;

    public int Int31() => (int)(Int63() >> 32);

    public long Int() => (long)((ulong)Int63() << 1 >> 1);

    public long Int63n(long n)
    {
        if (n <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(n), "invalid argument to Int63n");
        }
        if ((n & (n - 1)) == 0)
        {
            return Int63() & (n - 1);
        }
        long max = (long)((1UL << 63) - 1 - (1UL << 63) % (ulong)n);
        long v = Int63();
        while (v > max)
        {
            v = Int63();
        }
        return v % n;
    }

    public int Int31n(int n)
    {
        if (n <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(n), "invalid argument to Int31n");
        }
        if ((n & (n - 1)) == 0)
        {
            return Int31() & (n - 1);
        }
        int max = (int)((1U << 31) - 1 - (1U << 31) % (uint)n);
        int v = Int31();
        while (v > max)
        {
            v = Int31();
        }
        return v % n;
    }

    private int Int31nFast(int n)
    {
        uint v = Uint32();
        ulong prod = (ulong)v * (ulong)n;
        uint low = (uint)prod;
        if (low < (uint)n)
        {
            uint thresh = (uint)-n % (uint)n;
            while (low < thresh)
            {
                v = Uint32();
                prod = (ulong)v * (ulong)n;
                low = (uint)prod;
            }
        }
        return (int)(prod >> 32);
    }

    public long Intn(long n)
    {
        if (n <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(n), "invalid argument to Intn");
        }
        return n <= int.MaxValue ? Int31n((int)n) : Int63n(n);
    }

    public double Float64()
    {
        while (true)
        {
            double f = Int63() / 9223372036854775808.0;
            if (f != 1)
            {
                return f;
            }
        }
    }

    public float Float32()
    {
        while (true)
        {
            float f = (float)Float64();
            if (f != 1)
            {
                return f;
            }
        }
    }

    public long[] Perm(long n)
    {
        var m = new long[n];
        for (long i = 0; i < n; i++)
        {
            long j = Intn(i + 1);
            m[i] = m[j];
            m[j] = i;
        }
        return m;
    }

    public void Shuffle(long n, Action<long, long> swap)
    {
        if (n < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(n), "invalid argument to Shuffle");
        }
        long i = n - 1;
        for (; i > int.MaxValue - 1; i--)
        {
            swap(i, Int63n(i + 1));
        }
        for (; i > 0; i--)
        {
            swap(i, Int31nFast((int)(i + 1)));
        }
    }
}
