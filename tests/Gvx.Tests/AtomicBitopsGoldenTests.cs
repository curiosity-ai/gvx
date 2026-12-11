using System.Globalization;
using ABool = Gvx.AtomicBitops.Bool;
using AFloat64 = Gvx.AtomicBitops.Float64;
using AInt32 = Gvx.AtomicBitops.Int32;
using AInt64 = Gvx.AtomicBitops.Int64;
using AUint32 = Gvx.AtomicBitops.Uint32;
using AUint64 = Gvx.AtomicBitops.Uint64;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/atomicbitops (pkg/atomicbitops), plus concurrency and allocation tests.</summary>
public sealed class AtomicBitopsGoldenTests
{
    private sealed class Box
    {
        public AInt32 I32;
        public AUint32 U32;
        public AInt64 I64;
        public AUint64 U64;
        public ABool B;
        public AFloat64 F;
    }

    [Fact]
    public void MatchesGoVectors()
    {
        var b = new Box();
        int n = 0;
        foreach (string line in Golden.Lines("atomicbitops", "vectors.txt"))
        {
            string[] f = line.Split(' ');
            string got = f[0] switch
            {
                "i32" => I32(b, f),
                "u32" => U32(b, f),
                "i64" => I64(b, f),
                "u64" => U64(b, f),
                "bool" => BoolOp(b, f),
                "f64" => F64(b, f),
                _ => throw new InvalidDataException(line),
            };
            Assert.True(line == got, $"want {line}\n got {got}");
            n++;
        }
        Assert.Equal(5640, n);
    }

    private static string Line(string[] f, object ret, object state) =>
        $"{f[0]} {f[1]} {f[2]} {f[3]} {Fmt(ret)} {Fmt(state)}";

    private static string Fmt(object o) => o switch
    {
        bool v => v ? "true" : "false",
        IFormattable v => v.ToString(null, CultureInfo.InvariantCulture),
        _ => o.ToString()!,
    };

    private static string I32(Box b, string[] f)
    {
        int a = f[2] == "-" ? 0 : int.Parse(f[2], CultureInfo.InvariantCulture);
        int c = f[3] == "-" ? 0 : int.Parse(f[3], CultureInfo.InvariantCulture);
        ref AInt32 v = ref b.I32;
        object ret = "-";
        switch (f[1])
        {
            case "new": v = AtomicBitops.AtomicBitops.FromInt32(a); break;
            case "load": ret = v.Load(); break;
            case "racyload": ret = v.RacyLoad(); break;
            case "store": v.Store(a); break;
            case "racystore": v.RacyStore(a); break;
            case "add": ret = v.Add(a); break;
            case "racyadd": ret = v.RacyAdd(a); break;
            case "swap": ret = v.Swap(a); break;
            case "cas": ret = v.CompareAndSwap(a, c); break;
            default: throw new InvalidDataException(f[1]);
        }
        return Line(f, ret, v.RacyLoad());
    }

    private static string U32(Box b, string[] f)
    {
        uint a = f[2] == "-" ? 0 : uint.Parse(f[2], CultureInfo.InvariantCulture);
        uint c = f[3] == "-" ? 0 : uint.Parse(f[3], CultureInfo.InvariantCulture);
        ref AUint32 v = ref b.U32;
        object ret = "-";
        switch (f[1])
        {
            case "new": v = AtomicBitops.AtomicBitops.FromUint32(a); break;
            case "load": ret = v.Load(); break;
            case "racyload": ret = v.RacyLoad(); break;
            case "store": v.Store(a); break;
            case "racystore": v.RacyStore(a); break;
            case "add": ret = v.Add(a); break;
            case "racyadd": ret = v.RacyAdd(a); break;
            case "swap": ret = v.Swap(a); break;
            case "cas": ret = v.CompareAndSwap(a, c); break;
            case "and": AtomicBitops.AtomicBitops.AndUint32(ref v, a); break;
            case "or": AtomicBitops.AtomicBitops.OrUint32(ref v, a); break;
            case "xor": AtomicBitops.AtomicBitops.XorUint32(ref v, a); break;
            case "casp": ret = AtomicBitops.AtomicBitops.CompareAndSwapUint32(ref v, a, c); break;
            default: throw new InvalidDataException(f[1]);
        }
        return Line(f, ret, v.RacyLoad());
    }

    private static string I64(Box b, string[] f)
    {
        long a = f[2] == "-" ? 0 : long.Parse(f[2], CultureInfo.InvariantCulture);
        long c = f[3] == "-" ? 0 : long.Parse(f[3], CultureInfo.InvariantCulture);
        ref AInt64 v = ref b.I64;
        object ret = "-";
        switch (f[1])
        {
            case "new": v = AtomicBitops.AtomicBitops.FromInt64(a); break;
            case "load": ret = v.Load(); break;
            case "racyload": ret = v.RacyLoad(); break;
            case "store": v.Store(a); break;
            case "racystore": v.RacyStore(a); break;
            case "add": ret = v.Add(a); break;
            case "racyadd": ret = v.RacyAdd(a); break;
            case "swap": ret = v.Swap(a); break;
            case "cas": ret = v.CompareAndSwap(a, c); break;
            default: throw new InvalidDataException(f[1]);
        }
        return Line(f, ret, v.RacyLoad());
    }

    private static string U64(Box b, string[] f)
    {
        ulong a = f[2] == "-" ? 0 : ulong.Parse(f[2], CultureInfo.InvariantCulture);
        ulong c = f[3] == "-" ? 0 : ulong.Parse(f[3], CultureInfo.InvariantCulture);
        ref AUint64 v = ref b.U64;
        object ret = "-";
        switch (f[1])
        {
            case "new": v = AtomicBitops.AtomicBitops.FromUint64(a); break;
            case "load": ret = v.Load(); break;
            case "racyload": ret = v.RacyLoad(); break;
            case "store": v.Store(a); break;
            case "racystore": v.RacyStore(a); break;
            case "storerelaxed": v.StoreRelaxed(a); break;
            case "add": ret = v.Add(a); break;
            case "racyadd": ret = v.RacyAdd(a); break;
            case "swap": ret = v.Swap(a); break;
            case "cas": ret = v.CompareAndSwap(a, c); break;
            case "and": AtomicBitops.AtomicBitops.AndUint64(ref v, a); break;
            case "or": AtomicBitops.AtomicBitops.OrUint64(ref v, a); break;
            case "xor": AtomicBitops.AtomicBitops.XorUint64(ref v, a); break;
            case "casp": ret = AtomicBitops.AtomicBitops.CompareAndSwapUint64(ref v, a, c); break;
            default: throw new InvalidDataException(f[1]);
        }
        return Line(f, ret, v.RacyLoad());
    }

    private static string BoolOp(Box b, string[] f)
    {
        ref ABool v = ref b.B;
        bool a = f[2] == "true";
        bool c = f[3] == "true";
        object ret = "-";
        switch (f[1])
        {
            case "new": v = AtomicBitops.AtomicBitops.FromBool(a); break;
            case "load": ret = v.Load(); break;
            case "racyload": ret = v.RacyLoad(); break;
            case "store": v.Store(a); break;
            case "racystore": v.RacyStore(a); break;
            case "swap": ret = v.Swap(a); break;
            case "cas": ret = v.CompareAndSwap(a, c); break;
            case "u32store":
                v.Uint32.Store(uint.Parse(f[2], CultureInfo.InvariantCulture));
                ret = v.Load();
                break;
            default: throw new InvalidDataException(f[1]);
        }
        return Line(f, ret, v.Uint32.RacyLoad());
    }

    private static string F64(Box b, string[] f)
    {
        static double D(string s) => BitConverter.UInt64BitsToDouble(ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
        static string H(double d) => BitConverter.DoubleToUInt64Bits(d).ToString("x16", CultureInfo.InvariantCulture);
        ref AFloat64 v = ref b.F;
        double a = f[2] == "-" ? 0 : D(f[2]);
        double c = f[3] == "-" ? 0 : D(f[3]);
        object ret = "-";
        switch (f[1])
        {
            case "new": v = AtomicBitops.AtomicBitops.FromFloat64(a); break;
            case "load": ret = H(v.Load()); break;
            case "racyload": ret = H(v.RacyLoad()); break;
            case "store": v.Store(a); break;
            case "racystore": v.RacyStore(a); break;
            case "swap": ret = H(v.Swap(a)); break;
            case "cas": ret = v.CompareAndSwap(a, c); break;
            case "add": v.Add(a); break;
            default: throw new InvalidDataException(f[1]);
        }
        return Line(f, ret, H(v.RacyLoad()));
    }

    [Fact]
    public void ConcurrentReadModifyWritesLoseNothing()
    {
        const int threads = 4, iters = 50_000;
        var b = new Box();
        b.U32.Store(0xffffffff);
        Parallel.For(0, threads, new ParallelOptions { MaxDegreeOfParallelism = threads }, t =>
        {
            uint bit = 1u << t;
            for (int i = 0; i < iters; i++)
            {
                b.I32.Add(1);
                b.I64.Add(-1);
                b.U64.Add(3);
                b.F.Add(1.0);
                // Each thread owns one bit; flips by others must not lose it.
                AtomicBitops.AtomicBitops.AndUint32(ref b.U32, ~bit);
                AtomicBitops.AtomicBitops.XorUint64(ref b.U64, 0);
                AtomicBitops.AtomicBitops.OrUint32(ref b.U32, bit);
                AtomicBitops.AtomicBitops.XorUint32(ref b.U32, 1u << (t + 8));
            }
        });
        Assert.Equal(threads * iters, b.I32.Load());
        Assert.Equal(-threads * iters, b.I64.Load());
        Assert.Equal(3UL * threads * iters, b.U64.Load());
        Assert.Equal(threads * iters, b.F.Load());
        // Low bits were set last; each xor bit flipped an even number of times.
        Assert.Equal(0xffffffffu, b.U32.Load());
    }

    [Fact]
    public void ConcurrentCompareAndSwapPrevIsExclusive()
    {
        var b = new Box();
        int winners = 0;
        Parallel.For(0, 8, new ParallelOptions { MaxDegreeOfParallelism = 4 }, _ =>
        {
            if (AtomicBitops.AtomicBitops.CompareAndSwapUint64(ref b.U64, 0, 7) == 0)
            {
                Interlocked.Increment(ref winners);
            }
        });
        Assert.Equal(1, winners);
        Assert.Equal(7UL, b.U64.Load());
    }

    [Fact]
    public void Float64CompareAndSwapComparesBits()
    {
        var b = new Box();
        b.F.Store(-0.0);
        Assert.False(b.F.CompareAndSwap(0.0, 1));
        Assert.True(b.F.CompareAndSwap(-0.0, double.NaN));
        Assert.True(b.F.CompareAndSwap(double.NaN, 2));
        Assert.Equal(2.0, b.F.Load());
    }

    [Fact]
    public void OperationsDoNotAllocate()
    {
        var b = new Box();
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                b.I32.Add(1);
                b.U32.CompareAndSwap(0, 1);
                b.I64.Swap(i);
                b.U64.Store((ulong)i);
                b.B.Store(true);
                b.F.Add(0.5);
                AtomicBitops.AtomicBitops.XorUint64(ref b.U64, 3);
                AtomicBitops.AtomicBitops.AndUint32(ref b.U32, 3);
            }
        });
        Assert.Equal(0, bytes);
    }
}
