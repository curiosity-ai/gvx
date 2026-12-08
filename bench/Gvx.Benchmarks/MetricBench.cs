using BenchmarkDotNet.Attributes;
using Gvx.Metric;
using Gvx.Metric.Proto;
using M = Gvx.Metric.Metric;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_metric_test.go. Each op runs 1024 times per
// invocation, as in Go.

[Config(typeof(PortConfig))]
public class MetricBench
{
    private const int Ops = 1024;

    private readonly FieldValue[] _a = [new("a0"), new("a1"), new("a2")];
    private readonly FieldValue[] _b = [new("b0"), new("b1")];
    private readonly FieldValue[] _big = [.. Enumerable.Range(0, 60).Select(i => new FieldValue($"v{i:D2}"))];
    private readonly Uint64Metric _counter, _fields, _bigM;
    private readonly DistributionMetric _dist, _distFields;

    public MetricBench()
    {
        var set = new MetricSet(new Gvx.Eventchannel.MultiEmitter());
        var fa = Field.New("fa", _a);
        var fb = Field.New("fb", _b);
        _counter = Create(set, "/bench/counter", new Uint64Metadata { Cumulative = true });
        _fields = Create(set, "/bench/fields", new Uint64Metadata { Cumulative = true, Fields = [fa, fb] });
        _bigM = Create(set, "/bench/big", new Uint64Metadata { Fields = [Field.New("big", _big)] });
        set.NewDistributionMetric("/bench/dist", false, M.NewExponentialBucketer(20, 10, 1, 2), MetricMetadata.Types.Units.Nanoseconds, "", [], out var d);
        set.NewDistributionMetric("/bench/dist_fields", false, M.NewExponentialBucketer(20, 10, 1, 2), MetricMetadata.Types.Units.Nanoseconds, "", [fb, fa], out var df);
        _dist = d!;
        _distFields = df!;
    }

    private static Uint64Metric Create(MetricSet set, string name, Uint64Metadata md)
    {
        set.NewUint64Metric(name, md, out var m);
        return m!;
    }

    [Benchmark(Description = "Metric/CounterIncrement")]
    public ulong CounterIncrement()
    {
        for (int i = 0; i < Ops; i++)
        {
            _counter.Increment();
        }
        return _counter.Value();
    }

    [Benchmark(Description = "Metric/CounterIncrementFields")]
    public ulong CounterIncrementFields()
    {
        var a = _a[2];
        var b = _b[1];
        for (int i = 0; i < Ops; i++)
        {
            _fields.IncrementBy(3, a, b);
        }
        return _fields.Value(a, b);
    }

    [Benchmark(Description = "Metric/CounterIncrementBigField")]
    public ulong CounterIncrementBigField()
    {
        for (int i = 0; i < Ops; i++)
        {
            _bigM.Increment(_big[i % 60]);
        }
        return _bigM.Value(_big[7]);
    }

    [Benchmark(Description = "Metric/DistributionAddSample")]
    public void DistributionAddSample()
    {
        for (int i = 0; i < Ops; i++)
        {
            _dist.AddSample(i * 977L);
        }
    }

    [Benchmark(Description = "Metric/DistributionAddSampleFields")]
    public void DistributionAddSampleFields()
    {
        var a = _a[1];
        var b = _b[0];
        for (int i = 0; i < Ops; i++)
        {
            _distFields.AddSample(i * 977L, b, a);
        }
    }
}
