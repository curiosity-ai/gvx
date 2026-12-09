// Port of pkg/sentry/control/metrics.go, with the conversion of the metric
// package's neutral snapshots to Prometheus snapshots (the part of
// metric.GetSnapshot that builds prometheus types: Gvx.Metric cannot
// reference Gvx.Prometheus).

using System.Runtime.CompilerServices;
using Gvx.Metric;
using Gvx.Prometheus;
using Gvx.Sentry.Control.Controlapi;
using MetricPkg = Gvx.Metric.Metric;
using PromMetric = Gvx.Prometheus.Metric;

namespace Gvx.Sentry.Control;

/// <summary>Metrics-related control functions (Go: Metrics).</summary>
public sealed class Metrics
{
    /// <summary>The metric set; Go has one global set. Tests use their own.</summary>
    public MetricSet Set { get; set; } = MetricSet.Default;

    /// <summary>The metric registration data, for checking exported metrics (Go: GetRegisteredMetrics).</summary>
    public void GetRegisteredMetrics(GetRegisteredMetricsOpts _, MetricsRegistrationResponse output)
    {
        if (Set.GetMetricRegistration(out var registration) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
        output.RegisteredMetrics = registration;
    }

    /// <summary>Exports a snapshot of the metrics the options select (Go: Export).</summary>
    public void Export(MetricsExportOpts opts, MetricsExportData output)
    {
        Func<PromMetric, bool>? filterFunc = opts.FilterFunc();
        output.Snapshot = SnapshotConverter.GetSnapshot(Set, filterFunc);
    }

    internal static NotSupportedException Unported(string handler, string missing) =>
        new($"control: {handler} is not ported (needs {missing})");
}

/// <summary>The options of Metrics.GetRegisteredMetrics (Go: GetRegisteredMetricsOpts).</summary>
public sealed class GetRegisteredMetricsOpts;

/// <summary>
/// Builds Prometheus snapshots from the metric package's neutral snapshots
/// (Go: metric.GetSnapshot returning a *prometheus.Snapshot).
/// </summary>
public static class SnapshotConverter
{
    // Go keeps one *prometheus.Metric per registered metric; the
    // conversion keeps one per SnapshotMetric, so data points of one metric
    // share it.
    private static readonly ConditionalWeakTable<SnapshotMetric, PromMetric> s_metrics = new();

    /// <summary>
    /// Takes a snapshot of set, keeping the metrics filter accepts (Go:
    /// metric.GetSnapshot). Throws with Go's text when the set is not
    /// initialized.
    /// </summary>
    public static Snapshot GetSnapshot(MetricSet set, Func<PromMetric, bool>? filter)
    {
        // Go stamps the snapshot when it starts collecting.
        Snapshot snapshot = Snapshot.NewSnapshot();
        SnapshotOptions options = filter is null ? default : new SnapshotOptions(m => filter(ToPrometheus(m)));
        if (set.GetSnapshot(options, out MetricSnapshot? neutral) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
        foreach (SnapshotData d in neutral!.Data)
        {
            snapshot.Add(ToPrometheus(d));
        }
        return snapshot;
    }

    /// <summary>The Prometheus metric of m, the same object for every call with m.</summary>
    public static PromMetric ToPrometheus(SnapshotMetric m) =>
        s_metrics.GetValue(m, static m => new PromMetric
        {
            Name = m.Name,
            Help = m.Help,
            Type = m.Type switch
            {
                SnapshotMetricType.Counter => MetricType.Counter,
                SnapshotMetricType.Gauge => MetricType.Gauge,
                SnapshotMetricType.Histogram => MetricType.Histogram,
                _ => MetricType.Untyped,
            },
        });

    /// <summary>The Prometheus data point of d.</summary>
    public static Data ToPrometheus(SnapshotData d)
    {
        PromMetric metric = ToPrometheus(d.Metric);
        Dictionary<string, string>? labels = d.Labels is null ? null : new Dictionary<string, string>(d.Labels, StringComparer.Ordinal);
        if (d.Histogram is not { } h)
        {
            return Data.LabeledIntData(metric, labels, d.IntValue ?? 0);
        }
        var buckets = new Bucket[h.Buckets.Length];
        for (int i = 0; i < buckets.Length; i++)
        {
            SnapshotBucket b = h.Buckets[i];
            buckets[i] = new Bucket(new Number { Int = b.UpperBound.Int, Float = b.UpperBound.Float }, b.Samples);
        }
        return new Data
        {
            Metric = metric,
            Labels = labels,
            HistogramValue = new Histogram
            {
                Total = new Number { Int = h.Total },
                SumOfSquaredDeviations = new Number { Float = h.SumOfSquaredDeviations },
                Min = new Number { Int = h.Min },
                Max = new Number { Int = h.Max },
                Buckets = buckets,
            },
        };
    }
}
