// Port of the distribution and timer parts of pkg/metric/metric.go
// (Bucketer, ExponentialBucketer, DistributionMetric, distributionStatistics,
// TimerMetric, TimedOperation) and Go's math.Pow (math/pow.go).

using System.Diagnostics;
using System.Runtime.CompilerServices;
using Gvx.Metric.Proto;

namespace Gvx.Metric;

/// <summary>Buckets values into finite, distinct buckets (Go: metric.Bucketer).</summary>
public interface IBucketer
{
    /// <summary>The number of finite buckets.</summary>
    long NumFiniteBuckets();

    /// <summary>The inclusive lower bound of bucket i, for i in [0, NumFiniteBuckets()].</summary>
    long LowerBound(long bucketIndex);

    /// <summary>The bucket of sample: -1 for underflow, NumFiniteBuckets() for overflow.</summary>
    long BucketIndex(long sample);
}

/// <summary>Exponentially growing buckets (Go: metric.ExponentialBucketer).</summary>
public sealed class ExponentialBucketer : IBucketer
{
    private const int MinBuckets = 1;
    private const int MaxBuckets = 100;

    private readonly int _numFiniteBuckets;
    private readonly long _maxSample;
    private readonly long[] _lowerBounds;

    /// <summary>Go: NewExponentialBucketer. Throws where Go panics.</summary>
    public ExponentialBucketer(long numFiniteBuckets, ulong width, double scale, double growth)
    {
        if (numFiniteBuckets < MinBuckets || numFiniteBuckets > MaxBuckets)
        {
            throw new InvalidOperationException($"number of finite buckets must be in [{MinBuckets}, {MaxBuckets}]");
        }
        if (scale < 0 || growth < 0 || double.IsNaN(scale) || double.IsNaN(growth))
        {
            throw new InvalidOperationException(
                $"scale and growth for exponential buckets must be non-negative numbers, got scale={GoFixed6(scale)} and growth={GoFixed6(growth)}");
        }
        _numFiniteBuckets = (int)numFiniteBuckets;
        double w = width;
        _lowerBounds = new long[numFiniteBuckets + 1];
        for (int i = 1; i <= numFiniteBuckets; i++)
        {
            _lowerBounds[i] = GoMath.Int64(w * i + scale * GoMath.Pow(growth, i - 1));
            if (_lowerBounds[i] < 0)
            {
                throw new InvalidOperationException($"encountered bucket width overflow at bucket {i}");
            }
        }
        _maxSample = _lowerBounds[numFiniteBuckets] - 1;
    }

    /// <summary>Go fmt %f.</summary>
    private static string GoFixed6(double v) =>
        double.IsPositiveInfinity(v) ? "+Inf" : double.IsNegativeInfinity(v) ? "-Inf" : double.IsNaN(v) ? "NaN"
        : v.ToString("F6", System.Globalization.CultureInfo.InvariantCulture);

    public long NumFiniteBuckets() => _numFiniteBuckets;

    public long LowerBound(long bucketIndex) => _lowerBounds[bucketIndex];

    /// <summary>Binary search over the precomputed lower bounds.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public long BucketIndex(long sample)
    {
        if (sample < 0)
        {
            return -1;
        }
        if (sample == 0)
        {
            return 0;
        }
        if (sample > _maxSample)
        {
            return _numFiniteBuckets;
        }
        long[] lb = _lowerBounds;
        int low = 0, high = _numFiniteBuckets;
        while (true)
        {
            int pivot = (high + low) >> 1;
            if (sample < lb[pivot])
            {
                high = pivot;
                continue;
            }
            if (sample >= lb[pivot + 1])
            {
                low = pivot;
                continue;
            }
            return pivot;
        }
    }
}

/// <summary>Running statistics of a distribution, updated without locks (Go: distributionStatistics).</summary>
internal struct DistributionStatistics
{
    private ulong _sampleCount;
    private long _sampleSum;
    private long _ssdBits;
    private long _min;
    private long _max;

    /// <summary>Go: distributionStatistics.Update (Welford's online algorithm).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Update(long sample)
    {
        ulong newCount = Interlocked.Increment(ref _sampleCount);
        long newSum = Interlocked.Add(ref _sampleSum, sample);
        if (newCount > 1)
        {
            double f = sample;
            double oldMean = (double)(newSum - sample) / (newCount - 1);
            double newMean = (double)newSum / newCount;
            AddFloat(ref _ssdBits, (f - oldMean) * (f - newMean));
            for (long old = _min; sample < old && Interlocked.CompareExchange(ref _min, sample, old) != old; old = Volatile.Read(ref _min))
            {
            }
            for (long old = _max; sample > old && Interlocked.CompareExchange(ref _max, sample, old) != old; old = Volatile.Read(ref _max))
            {
            }
        }
        else
        {
            if (Interlocked.CompareExchange(ref _min, sample, 0) != 0)
            {
                for (long old = _min; sample < old && Interlocked.CompareExchange(ref _min, sample, old) != old; old = Volatile.Read(ref _min))
                {
                }
            }
            if (Interlocked.CompareExchange(ref _max, sample, 0) != 0)
            {
                for (long old = _max; sample > old && Interlocked.CompareExchange(ref _max, sample, old) != old; old = Volatile.Read(ref _max))
                {
                }
            }
        }
    }

    /// <summary>Go: atomicbitops.Float64.Add.</summary>
    private static void AddFloat(ref long bits, double v)
    {
        while (true)
        {
            long old = Volatile.Read(ref bits);
            long next = BitConverter.DoubleToInt64Bits(BitConverter.Int64BitsToDouble(old) + v);
            if (Interlocked.CompareExchange(ref bits, next, old) == old)
            {
                return;
            }
        }
    }

    /// <summary>A consistent snapshot (Go: distributionStatistics.Load).</summary>
    public DistributionStatisticsSnapshot Load()
    {
        var s = new DistributionStatisticsSnapshot(_sampleCount, _sampleSum, BitConverter.Int64BitsToDouble(_ssdBits), _min, _max);
        while (true)
        {
            ulong c = Volatile.Read(ref _sampleCount);
            if (c != s.SampleCount)
            {
                s = s with { SampleCount = c };
                continue;
            }
            long sum = Volatile.Read(ref _sampleSum);
            if (sum != s.SampleSum)
            {
                s = s with { SampleSum = sum };
                continue;
            }
            double ssd = BitConverter.Int64BitsToDouble(Volatile.Read(ref _ssdBits));
            // Go compares with !=, so a NaN sum retries forever there too.
            if (ssd != s.SumOfSquaredDeviations)
            {
                s = s with { SumOfSquaredDeviations = ssd };
                continue;
            }
            long min = Volatile.Read(ref _min);
            if (min != s.Min)
            {
                s = s with { Min = min };
                continue;
            }
            long max = Volatile.Read(ref _max);
            if (max != s.Max)
            {
                s = s with { Max = max };
                continue;
            }
            return s;
        }
    }
}

/// <summary>Go: distributionStatisticsSnapshot.</summary>
internal readonly record struct DistributionStatisticsSnapshot(ulong SampleCount, long SampleSum, double SumOfSquaredDeviations, long Min, long Max);

/// <summary>
/// A distribution of values in finite buckets, with min, max, and variance
/// statistics (Go: metric.DistributionMetric).
/// </summary>
public class DistributionMetric
{
    private protected readonly ExponentialBucketer Bucketer;
    internal readonly FieldMapper FieldsToKey;

    // samples[key] holds the underflow bucket, the finite buckets, and the
    // overflow bucket, in that order.
    internal readonly ulong[][] Samples;
    internal readonly DistributionStatistics[] Statistics;
    internal readonly MetricMetadata Metadata;
    internal readonly SnapshotMetric SnapshotMetric;

    internal DistributionMetric(ExponentialBucketer bucketer, FieldMapper fieldsToKey, MetricMetadata metadata, SnapshotMetric sm)
    {
        Bucketer = bucketer;
        FieldsToKey = fieldsToKey;
        long numBuckets = bucketer.NumFiniteBuckets() + 2;
        Samples = new ulong[fieldsToKey.NumKeys][];
        for (int i = 0; i < Samples.Length; i++)
        {
            Samples[i] = new ulong[numBuckets];
        }
        Statistics = new DistributionStatistics[fieldsToKey.NumKeys];
        Metadata = metadata;
        SnapshotMetric = sm;
    }

    /// <summary>Copy constructor: shares sample storage (Go copies the struct into TimerMetric).</summary>
    private protected DistributionMetric(DistributionMetric d)
    {
        Bucketer = d.Bucketer;
        FieldsToKey = d.FieldsToKey;
        Samples = d.Samples;
        Statistics = d.Statistics;
        Metadata = d.Metadata;
        SnapshotMetric = d.SnapshotMetric;
    }

    internal ExponentialBucketer ExponentialBucketer => Bucketer;

    /// <summary>Adds a sample. Must be called with the metric's number of fields.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void AddSample(long sample, params ReadOnlySpan<FieldValue> fields) =>
        AddSampleByKey(sample, FieldsToKey.Lookup(fields));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal void AddSampleByKey(long sample, long key)
    {
        long bucket = Bucketer.BucketIndex(sample);
        Interlocked.Increment(ref Samples[key][bucket + 1]);
        Statistics[key].Update(sample);
    }
}

/// <summary>A distribution of durations in nanoseconds (Go: metric.TimerMetric).</summary>
public sealed class TimerMetric : DistributionMetric
{
    internal TimerMetric(DistributionMetric d) : base(d)
    {
    }

    /// <summary>
    /// Starts timing an operation. fields may be a prefix of the metric's
    /// fields; Finish supplies the rest.
    /// </summary>
    public TimedOperation Start(params FieldValue[] fields) => new(this, fields, Metric.CheapNowNano());

    /// <summary>Starts timing with no fields, without allocating.</summary>
    public TimedOperation Start() => new(this, [], Metric.CheapNowNano());
}

/// <summary>An operation timed by a <see cref="TimerMetric"/> (Go: metric.TimedOperation).</summary>
public readonly struct TimedOperation
{
    private readonly TimerMetric _metric;
    private readonly FieldValue[] _partialFields;
    private readonly long _startedNs;

    internal TimedOperation(TimerMetric metric, FieldValue[] partialFields, long startedNs)
    {
        _metric = metric;
        _partialFields = partialFields;
        _startedNs = startedNs;
    }

    /// <summary>Records the elapsed time; extraFields completes the fields given to Start.</summary>
    public void Finish(params ReadOnlySpan<FieldValue> extraFields)
    {
        long ended = Metric.CheapNowNano();
        long key = _metric.FieldsToKey.LookupConcat(_partialFields, extraFields);
        _metric.AddSampleByKey(ended - _startedNs, key);
    }
}

/// <summary>Go math helpers whose results must match bit for bit.</summary>
internal static class GoMath
{
    /// <summary>Go's float64 to int64 conversion on amd64 (out of range gives MinValue).</summary>
    /// <summary>Go's math.NaN() bits, 0x7FF8000000000001.</summary>
    private static double GoNaN => BitConverter.Int64BitsToDouble(0x7FF8000000000001);

    internal static long Int64(double v) =>
        double.IsNaN(v) || v >= 9.2233720368547758e18 || v < -9.2233720368547758e18 ? long.MinValue : (long)v;

    /// <summary>
    /// Go's math.Pow: integer powers by repeated squaring, the fractional
    /// power through Exp and Log.
    /// </summary>
    internal static double Pow(double x, double y)
    {
        switch (x, y)
        {
            case (_, 0):
            case (1, _):
                return 1;
            case (_, 1):
                return x;
        }
        if (double.IsNaN(x) || double.IsNaN(y))
        {
            return GoNaN;
        }
        if (x == 0)
        {
            if (y < 0)
            {
                return double.IsNegative(x) && IsOddInt(y) ? double.NegativeInfinity : double.PositiveInfinity;
            }
            return double.IsNegative(x) && IsOddInt(y) ? x : 0;
        }
        if (double.IsInfinity(y))
        {
            if (x == -1)
            {
                return 1;
            }
            return (Math.Abs(x) < 1) == double.IsPositiveInfinity(y) ? 0 : double.PositiveInfinity;
        }
        if (double.IsInfinity(x))
        {
            if (double.IsNegativeInfinity(x))
            {
                return Pow(1 / x, -y);
            }
            return y < 0 ? 0 : double.PositiveInfinity;
        }
        if (y == 0.5)
        {
            return Math.Sqrt(x);
        }
        if (y == -0.5)
        {
            return 1 / Math.Sqrt(x);
        }
        double yi = Math.Truncate(Math.Abs(y));
        double yf = Math.Abs(y) - yi;
        if (yf != 0 && x < 0)
        {
            return GoNaN;
        }
        if (yi >= 9.2233720368547758e18)
        {
            if (x == -1)
            {
                return 1;
            }
            return (Math.Abs(x) < 1) == (y > 0) ? 0 : double.PositiveInfinity;
        }
        double a1 = 1.0;
        long ae = 0;
        if (yf != 0)
        {
            if (yf > 0.5)
            {
                yf--;
                yi++;
            }
            a1 = Exp(yf * Log(x));
        }
        double x1 = Frexp(x, out long xe);
        for (long i = (long)yi; i != 0; i >>= 1)
        {
            if (xe < -(1 << 12) || (1 << 12) < xe)
            {
                ae += xe;
                break;
            }
            if ((i & 1) == 1)
            {
                a1 *= x1;
                ae += xe;
            }
            x1 *= x1;
            xe <<= 1;
            if (x1 < .5)
            {
                x1 += x1;
                xe--;
            }
        }
        if (y < 0)
        {
            a1 = 1 / a1;
            ae = -ae;
        }
        return Ldexp(a1, ae);
    }

    /// <summary>Go math.Ldexp: frac * 2^exp, flushing below 2^-1075 to zero.</summary>
    private static double Ldexp(double frac, long exp)
    {
        if (frac == 0 || double.IsInfinity(frac) || double.IsNaN(frac))
        {
            return frac;
        }
        if (Math.Abs(frac) < 2.2250738585072014e-308)
        {
            frac *= 1L << 52;
            exp -= 52;
        }
        ulong x = BitConverter.DoubleToUInt64Bits(frac);
        exp += (long)((x >> 52) & 0x7ff) - 1023;
        if (exp < -1075)
        {
            return Math.CopySign(0, frac);
        }
        if (exp > 1023)
        {
            return frac < 0 ? double.NegativeInfinity : double.PositiveInfinity;
        }
        double m = 1;
        if (exp < -1022)
        {
            exp += 53;
            m = 1.0 / (1L << 53);
        }
        x &= ~(0x7ffUL << 52);
        x |= (ulong)(exp + 1023) << 52;
        return m * BitConverter.UInt64BitsToDouble(x);
    }

    /// <summary>
    /// Go's math.Log on amd64 (math/log_amd64.s): the FreeBSD algorithm
    /// without subnormal normalization.
    /// </summary>
    internal static double Log(double x)
    {
        const double hSqrt2 = 7.07106781186547524401e-01;
        const double ln2Hi = 6.93147180369123816490e-01, ln2Lo = 1.90821492927058770002e-10;
        const double l1 = 6.666666666666735130e-01, l2 = 3.999999999940941908e-01, l3 = 2.857142874366239149e-01;
        const double l4 = 2.222219843214978396e-01, l5 = 1.818357216161805012e-01, l6 = 1.531383769920937332e-01;
        const double l7 = 1.479819860511658591e-01;
        long bx = BitConverter.DoubleToInt64Bits(x);
        if ((bx & long.MaxValue) == 0)
        {
            return double.NegativeInfinity;
        }
        if (bx < 0)
        {
            return BitConverter.Int64BitsToDouble(0x7FF8000000000001);
        }
        if (bx >= 0x7FF0000000000000)
        {
            return x;
        }
        double f1 = BitConverter.Int64BitsToDouble((bx & 0x000FFFFFFFFFFFFF) | 0x3FE0000000000000);
        double k = (int)(((bx >> 52) & 0x7FF) - 0x3FE);
        // CMPSD with predicate 5 (not less than) on (sqrt(2)/2, f1).
        double adj = !(hSqrt2 < f1) ? 1.0 : 0.0;
        k -= adj;
        f1 *= adj + 1.0;
        double f = f1 - 1.0;
        double s = f / (2.0 + f);
        double s2 = s * s;
        double s4 = s2 * s2;
        double t1 = s2 * ((((l7 * s4) + l5) * s4 + l3) * s4 + l1);
        double t2 = s4 * (((l6 * s4) + l4) * s4 + l2);
        double r = t1 + t2;
        double hfsq = 0.5 * f * f;
        return k * ln2Hi - ((hfsq - (s * (hfsq + r) + k * ln2Lo)) - f);
    }

    /// <summary>
    /// Whether Exp takes the FMA variant. Go on amd64 selects it when the CPU
    /// has AVX and FMA. Other hosts run no amd64 code, so they take the FMA
    /// variant that every current amd64 CPU, and the oracle, uses.
    /// Math.FusedMultiplyAdd rounds once on every host.
    /// </summary>
    private static readonly bool s_expUseFma = !System.Runtime.Intrinsics.X86.X86Base.IsSupported ||
        (System.Runtime.Intrinsics.X86.Fma.IsSupported && System.Runtime.Intrinsics.X86.Avx.IsSupported);

    /// <summary>
    /// Go's math.Exp on amd64 (math/exp_amd64.s), including its FMA variant,
    /// which Go selects when the CPU has AVX and FMA.
    /// </summary>
    internal static double Exp(double x)
    {
        const double log2e = 1.4426950408889634073599246810018920;
        const double ln2u = 0.69314718055966295651160180568695068359375;
        const double ln2l = 0.28235290563031577122588448175013436025525412068e-12;
        const double overflow = 7.09782712893384e+02;
        const double c0 = 0.5, c1 = 1.0, c2 = 2.0, c3 = 1.6666666666666666667e-1, c4 = 4.1666666666666666667e-2;
        const double c5 = 8.3333333333333333333e-3, c6 = 1.3888888888888888889e-3, c7 = 1.9841269841269841270e-4;
        const double c8 = 2.4801587301587301587e-5;
        long bits = BitConverter.DoubleToInt64Bits(x);
        if ((bits & long.MaxValue) >= 0x7FF0000000000000)
        {
            return bits == unchecked((long)0xFFF0000000000000) ? 0 : x;
        }
        if (x > overflow)
        {
            return double.PositiveInfinity;
        }
        // CVTSD2SL rounds to nearest even; out of range gives int.MinValue.
        double t = log2e * x;
        double rt = Math.Round(t, MidpointRounding.ToEven);
        int e = rt >= int.MinValue && rt <= int.MaxValue ? (int)rt : int.MinValue;
        double fe = e;
        double r;
        if (s_expUseFma)
        {
            x = Math.FusedMultiplyAdd(-fe, ln2u, x);
            x = Math.FusedMultiplyAdd(-fe, ln2l, x);
            x *= 0.0625;
            r = c8;
            r = Math.FusedMultiplyAdd(r, x, c7);
            r = Math.FusedMultiplyAdd(r, x, c6);
            r = Math.FusedMultiplyAdd(r, x, c5);
            r = Math.FusedMultiplyAdd(r, x, c4);
            r = Math.FusedMultiplyAdd(r, x, c3);
            r = Math.FusedMultiplyAdd(r, x, c0);
            r = Math.FusedMultiplyAdd(r, x, c1);
            x *= r;
            x *= x + c2;
            x *= x + c2;
            x *= x + c2;
            x = Math.FusedMultiplyAdd(x, x + c2, c1);
        }
        else
        {
            x -= fe * ln2u;
            x -= fe * ln2l;
            x *= 0.0625;
            r = c8 * x + c7;
            r = r * x + c6;
            r = r * x + c5;
            r = r * x + c4;
            r = r * x + c3;
            r = r * x + c0;
            r = r * x + c1;
            x *= r;
            x *= c2 + x;
            x *= c2 + x;
            x *= c2 + x;
            x *= c2 + x;
            x += c1;
        }
        long be = (long)e + 0x3FF;
        if (be <= 0)
        {
            if (be < -52)
            {
                return 0;
            }
            x *= BitConverter.Int64BitsToDouble((be + 0x3FE) << 52);
            be = 1;
        }
        else if (be >= 0x7FF)
        {
            return double.PositiveInfinity;
        }
        return x * BitConverter.Int64BitsToDouble(be << 52);
    }

    private static bool IsOddInt(double x)
    {
        if (Math.Abs(x) >= (1L << 53))
        {
            return false;
        }
        double xi = Math.Truncate(x);
        return xi == x && ((long)xi & 1) == 1;
    }

    /// <summary>Go math.Frexp: frac in [0.5, 1) and exp with x == frac * 2^exp.</summary>
    private static double Frexp(double f, out long exp)
    {
        exp = 0;
        if (f == 0 || double.IsInfinity(f) || double.IsNaN(f))
        {
            return f;
        }
        if (Math.Abs(f) < 2.2250738585072014e-308)
        {
            f *= 1L << 52;
            exp = -52;
        }
        ulong x = BitConverter.DoubleToUInt64Bits(f);
        exp += (long)((x >> 52) & 0x7ff) - 1023 + 1;
        x &= ~(0x7ffUL << 52);
        x |= (ulong)(-1 + 1023) << 52;
        return BitConverter.UInt64BitsToDouble(x);
    }
}

/// <summary>Monotonic nanoseconds (Go: gohacks.Nanotime).</summary>
internal static class Nanotime
{
    private static readonly double s_scale = 1e9 / Stopwatch.Frequency;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static long Now() =>
        Stopwatch.Frequency == 1_000_000_000 ? Stopwatch.GetTimestamp() : (long)(Stopwatch.GetTimestamp() * s_scale);
}
