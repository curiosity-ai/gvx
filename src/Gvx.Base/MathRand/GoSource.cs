// Port of rngSource (Go src/math/rand/rng.go), the source that
// rand.NewSource returns, and of lockedRandomSource (pkg/tcpip/stack/
// rand.go). Values drawn from a seeded source reach checkpoints (the TCP
// dispatcher's hash seed, IPv6 temporary address desync factors), so the
// port follows Go's additive lagged Fibonacci generator exactly. The
// seeding table is RngCooked.g.cs.

namespace Gvx.MathRand;

/// <summary>Go's math/rand source of a seed (rand.NewSource). Not safe for concurrent use.</summary>
public sealed partial class GoSource : ISource64
{
    private const int RngLen = 607;
    private const int RngTap = 273;
    private const long RngMask = long.MaxValue;
    private const int Int32Max = int.MaxValue;

    private int _tap;
    private int _feed;
    private readonly long[] _vec = new long[RngLen];

    /// <summary>A source seeded with seed (rand.NewSource).</summary>
    public GoSource(long seed) => Seed(seed);

    // Go: seedrand, x[n+1] = 48271 * x[n] mod (2**31 - 1).
    private static int SeedRand(int x)
    {
        const int A = 48271;
        const int Q = 44488;
        const int R = 3399;
        int hi = x / Q;
        int lo = x % Q;
        x = (A * lo) - (R * hi);
        if (x < 0)
        {
            x += Int32Max;
        }
        return x;
    }

    public void Seed(long seed)
    {
        _tap = 0;
        _feed = RngLen - RngTap;
        seed %= Int32Max;
        if (seed < 0)
        {
            seed += Int32Max;
        }
        if (seed == 0)
        {
            seed = 89482311;
        }
        int x = (int)seed;
        for (int i = -20; i < RngLen; i++)
        {
            x = SeedRand(x);
            if (i >= 0)
            {
                long u = (long)x << 40;
                x = SeedRand(x);
                u ^= (long)x << 20;
                x = SeedRand(x);
                u ^= x;
                u ^= RngCooked[i];
                _vec[i] = u;
            }
        }
    }

    public long Int63() => (long)(Uint64() & RngMask);

    public ulong Uint64()
    {
        _tap--;
        if (_tap < 0)
        {
            _tap += RngLen;
        }
        _feed--;
        if (_feed < 0)
        {
            _feed += RngLen;
        }
        long x = _vec[_feed] + _vec[_tap];
        _vec[_feed] = x;
        return (ulong)x;
    }
}

/// <summary>A thread-safe source over another one, without Uint64 (Go: stack.lockedRandomSource).</summary>
public sealed class LockedSource(ISource src) : ISource
{
    private readonly Lock _mu = new();

    public long Int63()
    {
        lock (_mu)
        {
            return src.Int63();
        }
    }

    public void Seed(long seed)
    {
        lock (_mu)
        {
            src.Seed(seed);
        }
    }
}
