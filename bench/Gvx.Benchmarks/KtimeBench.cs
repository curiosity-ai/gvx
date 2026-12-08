using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Sentry.Ktime;
using Gvx.Waiter;
using ITimer = Gvx.Sentry.Ktime.ITimer;
using KTime = Gvx.Sentry.Ktime.Time;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_ktime_test.go. Each op runs 1024 times per
// invocation, as in Go. Inputs come from the same PCG stream as the oracle's
// ktimeValue.

[Config(typeof(PortConfig))]
public class KtimeBench
{
    private const int Ops = 1024;

    private static readonly long[] s_edges =
    [
        long.MinValue, long.MinValue + 1, long.MinValue / 2, -1_000_000_000_000_000_000, -9223372037, -9223372036,
        -1_000_000_001, -1_000_000_000, -999999999, -1000, -999, -1, 0, 1, 2, 999, 1000, 999999, 1_000_000,
        999999999, 1_000_000_000, 1_000_000_001, 9223372036, 9223372037, 9223372036854775, 1_000_000_000_000_000_000,
        long.MaxValue / 2, long.MaxValue - 1_000_000_000, long.MaxValue - 1, long.MaxValue,
    ];

    private readonly KTime[] _ts = new KTime[Ops];
    private readonly long[] _ds = new long[Ops];
    private readonly Setting[] _ss = new Setting[Ops];
    private readonly Listener _l = new();
    private readonly SyntheticTimer[] _timers = new SyntheticTimer[16];
    private SyntheticClock _setClock = null!;
    private SyntheticClock _addClock = null!;
    private SampledTimer _sampled = null!;

    private sealed class Listener : IListener
    {
        public ulong N;

        public void NotifyTimer(ulong exp) => N += exp;
    }

    private sealed class FrozenClock : ISampledClock
    {
        public KTime Now() => KTime.ZeroTime;

        public ITimer NewTimer(IListener listener) => new SampledTimer(this, listener);

        public long WallTimeUntil(KTime t, KTime now) => new WallRateClock().WallTimeUntil(t, now);

        public EventMask Readiness(EventMask mask) => 0;

        public Errno EventRegister(Entry e) => NoClockEvents.Instance.EventRegister(e);

        public void EventUnregister(Entry e) => NoClockEvents.Instance.EventUnregister(e);
    }

    private static long Value(GoPcg r)
    {
        switch (r.IntN(5))
        {
            case 0:
                return s_edges[r.IntN(s_edges.Length)];
            case 1:
                return s_edges[r.IntN(s_edges.Length)] + r.Int64N(2001) - 1000;
            case 2:
                return r.Int64N(2_000_000_000_000) - 1_000_000_000_000;
            case 3:
                return r.Int64N(4_000_000_000) - 2_000_000_000;
            default:
                long v = r.Int64();
                if (r.IntN(2) == 0)
                {
                    v = -v;
                }
                return v;
        }
    }

    [GlobalSetup]
    public void Setup()
    {
        var r = new GoPcg(41, 42);
        for (int i = 0; i < Ops; i++)
        {
            _ts[i] = KTime.FromNanoseconds(Value(r));
            _ds[i] = Value(r);
        }
        for (int i = 0; i < Ops; i++)
        {
            long p = _ds[i] & ((1L << 32) - 1);
            _ss[i] = new Setting { Enabled = i % 8 != 0, Next = _ts[i], Period = p };
        }
        _setClock = new SyntheticClock();
        for (int i = 0; i < _timers.Length; i++)
        {
            _timers[i] = new SyntheticTimer(_setClock, _l);
            _timers[i].Set(new Setting { Enabled = true, Next = KTime.FromNanoseconds(1000 + i), Period = 10 }, null);
        }
        _addClock = new SyntheticClock();
        for (int i = 0; i < 64; i++)
        {
            var t = new SyntheticTimer(_addClock, _l);
            t.Set(new Setting { Enabled = true, Next = KTime.FromNanoseconds(1 + i), Period = 16 + i }, null);
        }
        _sampled = new SampledTimer(new FrozenClock(), _l);
    }

    [GlobalCleanup]
    public void Cleanup() => _sampled.Destroy();

    [Benchmark(Description = "Ktime/TimeAddSub")]
    public long TimeAddSub()
    {
        long acc = 0;
        KTime[] ts = _ts;
        long[] ds = _ds;
        for (int i = 0; i < Ops; i++)
        {
            KTime t = ts[i].Add(ds[i]);
            acc += t.Sub(ts[(i + 1) & (Ops - 1)]);
        }
        return acc;
    }

    [Benchmark(Description = "Ktime/SettingAt")]
    public ulong SettingAt()
    {
        ulong acc = 0;
        Setting[] ss = _ss;
        KTime[] ts = _ts;
        for (int i = 0; i < Ops; i++)
        {
            (Setting s, ulong exp) = ss[i].At(ts[(i + 7) & (Ops - 1)]);
            acc += exp + (ulong)s.Next.Nanoseconds();
        }
        return acc;
    }

    [Benchmark(Description = "Ktime/SyntheticTimerSet")]
    public ulong SyntheticTimerSet()
    {
        for (int i = 0; i < Ops; i++)
        {
            _timers[i & 15].Set(new Setting { Enabled = true, Next = KTime.FromNanoseconds(1000 + (i & 255)), Period = 10 }, null);
        }
        return _l.N;
    }

    [Benchmark(Description = "Ktime/SyntheticClockAdd")]
    public ulong SyntheticClockAdd()
    {
        for (int i = 0; i < Ops; i++)
        {
            _addClock.Add(3);
        }
        return _l.N;
    }

    [Benchmark(Description = "Ktime/SampledTimerSet")]
    public ulong SampledTimerSet()
    {
        for (int i = 0; i < Ops; i++)
        {
            _sampled.Set(new Setting { Enabled = true, Next = KTime.FromNanoseconds(1_000_000_000_000_000 + i), Period = 3_600_000_000_000 }, null);
        }
        return _l.N;
    }
}

/// <summary>Go's math/rand/v2 PCG source with the Rand methods the oracle uses.</summary>
internal sealed class GoPcg(ulong hi, ulong lo)
{
    private ulong _hi = hi;
    private ulong _lo = lo;

    public ulong Uint64()
    {
        const ulong mulHi = 2549297995355413924, mulLo = 4865540595714422341;
        const ulong incHi = 6364136223846793005, incLo = 1442695040888963407;
        ulong hi = Math.BigMul(_lo, mulLo, out ulong lo);
        hi += (_hi * mulLo) + (_lo * mulHi);
        ulong newLo = lo + incLo;
        hi += incHi + (newLo < lo ? 1UL : 0UL);
        _lo = newLo;
        _hi = hi;
        const ulong cheapMul = 0xda942042e4dd58b5;
        hi ^= hi >> 32;
        hi *= cheapMul;
        hi ^= hi >> 48;
        hi *= _lo | 1;
        return hi;
    }

    public long Int64() => (long)(Uint64() & ~(1UL << 63));

    public long Int64N(long n) => (long)Uint64N((ulong)n);

    public int IntN(int n) => (int)Uint64N((ulong)n);

    private ulong Uint64N(ulong n)
    {
        if ((n & (n - 1)) == 0)
        {
            return Uint64() & (n - 1);
        }
        ulong hi = Math.BigMul(Uint64(), n, out ulong lo);
        if (lo < n)
        {
            ulong thresh = (0 - n) % n;
            while (lo < thresh)
            {
                hi = Math.BigMul(Uint64(), n, out lo);
            }
        }
        return hi;
    }
}
