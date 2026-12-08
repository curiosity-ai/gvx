// Port of pkg/metric/condmetric.go: no-op metrics for builds without
// profiling metrics, and the builder that registers real ones.

using Gvx.Metric.Proto;

namespace Gvx.Metric;

/// <summary>A uint64 metric that records nothing (Go: FakeUint64Metric).</summary>
public sealed class FakeUint64Metric
{
    public ulong Value(params ReadOnlySpan<FieldValue> fieldValues) => 0;

    public void Increment(params ReadOnlySpan<FieldValue> fieldValues)
    {
    }

    public void Decrement(params ReadOnlySpan<FieldValue> fieldValues)
    {
    }

    public void IncrementBy(ulong v, params ReadOnlySpan<FieldValue> fieldValues)
    {
    }

    public void Set(ulong v, params ReadOnlySpan<FieldValue> fieldValues)
    {
    }
}

/// <summary>A distribution that records nothing (Go: FakeDistributionMetric).</summary>
public sealed class FakeDistributionMetric
{
    public void AddSample(long sample, params ReadOnlySpan<FieldValue> fields)
    {
    }
}

/// <summary>A timer that records nothing (Go: FakeTimerMetric).</summary>
public sealed class FakeTimerMetric
{
    public FakeTimedOperation Start(params ReadOnlySpan<FieldValue> fields) => default;
}

/// <summary>Go: FakeTimedOperation.</summary>
public readonly struct FakeTimedOperation
{
    public void Finish(params ReadOnlySpan<FieldValue> extraFields)
    {
    }
}

/// <summary>Builds metrics that record nothing and register nowhere (Go: FakeMetricBuilder).</summary>
public sealed class FakeMetricBuilder
{
    public Errors.GoError? NewUint64Metric(string name, Uint64Metadata metadata, out FakeUint64Metric m)
    {
        m = new FakeUint64Metric();
        return null;
    }

    public FakeUint64Metric MustCreateNewUint64Metric(string name, Uint64Metadata metadata) => new();

    public Errors.GoError? NewDistributionMetric(string name, bool sync, IBucketer bucketer, MetricMetadata.Types.Units unit,
        string description, Field[] fields, out FakeDistributionMetric m)
    {
        m = new FakeDistributionMetric();
        return null;
    }

    public FakeDistributionMetric MustCreateNewDistributionMetric(string name, bool sync, IBucketer bucketer,
        MetricMetadata.Types.Units unit, string description, params Field[] fields) => new();

    public Errors.GoError? NewTimerMetric(string name, IBucketer nanoBucketer, string description, Field[] fields, out FakeTimerMetric m)
    {
        m = new FakeTimerMetric();
        return null;
    }

    public FakeTimerMetric MustCreateNewTimerMetric(string name, IBucketer nanoBucketer, string description, params Field[] fields) => new();
}

/// <summary>
/// Builds real metrics and remembers uint64 ones as profiling candidates
/// (Go: RealMetricBuilder).
/// </summary>
public sealed class RealMetricBuilder
{
    private readonly MetricSet _set;

    internal RealMetricBuilder(MetricSet set) => _set = set;

    public Errors.GoError? NewUint64Metric(string name, Uint64Metadata metadata, out Uint64Metric? m)
    {
        var err = _set.NewUint64Metric(name, metadata, out m);
        if (err is not null)
        {
            return err;
        }
        _set.DefinedProfilingMetrics.Add(m!.Name);
        return null;
    }

    public Uint64Metric MustCreateNewUint64Metric(string name, Uint64Metadata metadata)
    {
        if (NewUint64Metric(name, metadata, out var m) is { } err)
        {
            throw new InvalidOperationException($"Unable to create metric {Field.GoQuote(name)}: {err.Message}");
        }
        return m!;
    }

    public Errors.GoError? NewDistributionMetric(string name, bool sync, IBucketer bucketer, MetricMetadata.Types.Units unit,
        string description, Field[] fields, out DistributionMetric? m) =>
        _set.NewDistributionMetric(name, sync, bucketer, unit, description, fields, out m);

    public DistributionMetric MustCreateNewDistributionMetric(string name, bool sync, IBucketer bucketer,
        MetricMetadata.Types.Units unit, string description, params Field[] fields)
    {
        if (NewDistributionMetric(name, sync, bucketer, unit, description, fields, out var m) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
        return m!;
    }

    public Errors.GoError? NewTimerMetric(string name, IBucketer nanoBucketer, string description, Field[] fields, out TimerMetric? m) =>
        _set.NewTimerMetric(name, nanoBucketer, description, fields, out m);

    public TimerMetric MustCreateNewTimerMetric(string name, IBucketer nanoBucketer, string description, params Field[] fields)
    {
        if (NewTimerMetric(name, nanoBucketer, description, fields, out var m) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
        return m!;
    }
}
