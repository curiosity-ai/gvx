// C# twin of oracle/bench_prometheus_test.go: exposition text writing and
// snapshot verification.
using System.Globalization;
using BenchmarkDotNet.Attributes;
using Gvx.Metric.Proto;
using Gvx.Prometheus;
using PMetric = Gvx.Prometheus.Metric;
using PData = Gvx.Prometheus.Data;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class PrometheusBench
{
    private Dictionary<Snapshot, SnapshotExportOptions> _snaps = null!;
    private readonly ReusableWriter _writer = new();
    private readonly MemoryStream _out = new(1 << 16);
    private Verifier _verifier = null!;
    private readonly PMetric _counter = new() { Name = "requests_total", Type = MetricType.Counter, Help = "Total requests." };
    private Dictionary<string, string>[] _labels = null!;
    private long _n;

    /// <summary>promBenchSnapshot in the Go benchmark.</summary>
    internal static Dictionary<Snapshot, SnapshotExportOptions> Snapshot()
    {
        var counter = new PMetric { Name = "requests_total", Type = MetricType.Counter, Help = "Total requests." };
        var hist = new PMetric { Name = "latency", Type = MetricType.Histogram, Help = "Latency." };
        var s = new Snapshot { When = new Timestamp(1700000000, 123456789) };
        for (int i = 0; i < 20; i++)
        {
            s.Add(PData.LabeledIntData(counter, new Dictionary<string, string> { ["code"] = (200 + i).ToString(CultureInfo.InvariantCulture), ["method"] = "GET" }, i * 1000));
        }
        s.Add(new PData
        {
            Metric = hist,
            HistogramValue = new Histogram
            {
                Total = new Number(12345),
                Min = new Number(1),
                Max = new Number(999),
                SumOfSquaredDeviations = new Number(1.5),
                Buckets = [new Bucket(new Number(0), 1), new Bucket(new Number(10), 5), new Bucket(new Number(100), 7), new Bucket(new Number(double.PositiveInfinity), 2)],
            },
        });
        return new() { [s] = new SnapshotExportOptions { ExporterPrefix = "sandbox_", ExtraLabels = new Dictionary<string, string> { ["sandbox"] = "abc" } } };
    }

    [GlobalSetup]
    public void Setup()
    {
        _snaps = Snapshot();
        var field = new MetricMetadata.Types.Field { FieldName = "code" };
        _labels = new Dictionary<string, string>[20];
        for (int i = 0; i < 20; i++)
        {
            string code = (200 + i).ToString(CultureInfo.InvariantCulture);
            field.AllowedValues.Add(code);
            _labels[i] = new Dictionary<string, string> { ["code"] = code };
        }
        var reg = new MetricRegistration();
        reg.Metrics.Add(new MetricMetadata
        {
            Name = "/requests",
            PrometheusName = "requests_total",
            Description = "Total requests.",
            Cumulative = true,
            Type = MetricMetadata.Types.Type.Uint64,
            Fields = { field },
        });
        if (Verifier.Create(reg, out Verifier? v) is not null)
        {
            throw new InvalidOperationException("verifier");
        }
        _verifier = v!;
    }

    [Benchmark(Description = "PrometheusWrite")]
    public long Write()
    {
        _out.Position = 0;
        _writer.Write(_out, default, _snaps, out long n);
        return n;
    }

    [Benchmark(Description = "PrometheusVerify")]
    public void Verify()
    {
        _n++;
        var s = new Snapshot { When = Timestamp.Now() };
        for (int i = 0; i < 20; i++)
        {
            s.Add(PData.LabeledIntData(_counter, _labels[i], _n * (i + 1)));
        }
        if (_verifier.Verify(s) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
    }
}
