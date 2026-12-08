// Port of the package-level API of pkg/metric/metric.go,
// pkg/metric/metric_custom.go, pkg/metric/metric_unsafe.go, and
// pkg/metric/sentry_profiling.go. Every function forwards to
// MetricSet.Default, Go's global metric set.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Metric.Proto;

namespace Gvx.Metric;

/// <summary>Package-level metric functions and globals (Go: package metric).</summary>
public static class Metric
{
    public static readonly GoError ErrNameInUse = new("metric name already in use");
    public static readonly GoError ErrInitializationDone = new("metric cannot be created after initialization is complete");
    public static readonly GoError ErrFieldValueContainsIllegalChar = new("metric field value contains illegal character");
    public static readonly GoError ErrFieldHasNoAllowedValues = new("metric field does not define any allowed values");
    public static readonly GoError ErrTooManyFieldCombinations = new("metric has too many combinations of allowed field values");
    public static readonly GoError ErrNotYetInitialized = new("metrics are not yet initialized");

    public static readonly FieldValue WeirdnessTypeTimeFallback = new("time_fallback");
    public static readonly FieldValue WeirdnessTypePartialResult = new("partial_result");
    public static readonly FieldValue WeirdnessTypeVsyscallCount = new("vsyscall_count");
    public static readonly FieldValue WeirdnessTypeWatchdogStuckStartup = new("watchdog_stuck_startup");
    public static readonly FieldValue WeirdnessTypeWatchdogStuckTasks = new("watchdog_stuck_tasks");
    public static readonly FieldValue SuspiciousOperationsTypeOpenedWriteExecuteFile = new("opened_write_execute_file");
    public static readonly FieldValue EntryPointTypeRunsc = new("runsc");
    public static readonly FieldValue EntryPointTypeSandboxExec = new("sandbox_exec");

    /// <summary>Counts weird occurrences such as time fallback (Go: WeirdnessMetric).</summary>
    public static Uint64Metric WeirdnessMetric => MetricSet.Default.Builtins.Weirdness;

    /// <summary>Counts suspicious operations (Go: SuspiciousOperationsMetric).</summary>
    public static Uint64Metric SuspiciousOperationsMetric => MetricSet.Default.Builtins.SuspiciousOperations;

    /// <summary>How the sentry process was created (Go: SentryEntryPointMetric).</summary>
    public static Uint64Metric SentryEntryPointMetric => MetricSet.Default.Builtins.SentryEntryPoint;

    /// <summary>Go: metric.SentryProfiling (built without condmetric_profiling).</summary>
    public static RealMetricBuilder SentryProfiling => MetricSet.Default.Builtins.SentryProfiling;

    /// <summary>The metrics Go registers at package init, created in a given set.</summary>
    internal sealed class BuiltinMetrics(MetricSet set)
    {
        public readonly Uint64Metric Weirdness = MustCreateNewUint64Metric(set, "/weirdness", new Uint64Metadata
        {
            Cumulative = true,
            Sync = true,
            Description = "Increment for weird occurrences of problems such as time fallback, partial result, vsyscalls invoked in the sandbox, watchdog startup timeouts and stuck tasks.",
            Fields =
            [
                Field.New("weirdness_type",
                    WeirdnessTypeTimeFallback,
                    WeirdnessTypePartialResult,
                    WeirdnessTypeVsyscallCount,
                    WeirdnessTypeWatchdogStuckStartup,
                    WeirdnessTypeWatchdogStuckTasks),
            ],
        });

        public readonly Uint64Metric SuspiciousOperations = MustCreateNewUint64Metric(set, "/suspicious_operations", new Uint64Metadata
        {
            Cumulative = true,
            Sync = true,
            Description = "Increment for suspicious operations such as opening an executable file to write from a gofer.",
            Fields = [Field.New("operation_type", SuspiciousOperationsTypeOpenedWriteExecuteFile)],
        });

        public readonly Uint64Metric SentryEntryPoint = MustCreateNewUint64Metric(set, "/sentry_entry_point", new Uint64Metadata
        {
            Cumulative = true,
            Sync = true,
            Description = "The method that was used to create the sentry process.",
            Fields = NewFieldsEntryPointType(),
        });

        public readonly RealMetricBuilder SentryProfiling = new(set);
    }

    /// <summary>Go: NewFieldsEntryPointType.</summary>
    public static Field[] NewFieldsEntryPointType() => [Field.New("entry_point_type", EntryPointTypeRunsc, EntryPointTypeSandboxExec)];

    /// <summary>Monotonic nanoseconds (Go: CheapNowNano).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static long CheapNowNano() => Nanotime.Now();

    public static GoError? Initialize() => MetricSet.Default.Initialize();

    public static GoError? Disable() => MetricSet.Default.Disable();

    public static GoError? GetMetricRegistration(out MetricRegistration? reg) => MetricSet.Default.GetMetricRegistration(out reg);

    public static GoError? RegisterCustomUint64Metric(string name, Uint64Metadata metadata, Uint64ValueFunc value) =>
        MetricSet.Default.RegisterCustomUint64Metric(name, metadata, value);

    /// <summary>Go: MustRegisterCustomUint64Metric; throws where Go panics.</summary>
    public static void MustRegisterCustomUint64Metric(string name, Uint64Metadata metadata, Uint64ValueFunc value)
    {
        if (RegisterCustomUint64Metric(name, metadata, value) is { } err)
        {
            throw new InvalidOperationException($"Unable to register metric {Field.GoQuote(name)}: {err.Message}");
        }
    }

    public static GoError? NewUint64Metric(string name, Uint64Metadata metadata, out Uint64Metric? m) =>
        MetricSet.Default.NewUint64Metric(name, metadata, out m);

    /// <summary>Go: MustCreateNewUint64Metric.</summary>
    public static Uint64Metric MustCreateNewUint64Metric(string name, Uint64Metadata metadata) =>
        MustCreateNewUint64Metric(MetricSet.Default, name, metadata);

    internal static Uint64Metric MustCreateNewUint64Metric(MetricSet set, string name, Uint64Metadata metadata)
    {
        if (set.NewUint64Metric(name, metadata, out var m) is { } err)
        {
            throw new InvalidOperationException($"Unable to create metric {Field.GoQuote(name)}: {err.Message}");
        }
        return m!;
    }

    public static GoError? NewDistributionMetric(string name, bool sync, IBucketer bucketer, MetricMetadata.Types.Units unit,
        string description, Field[] fields, out DistributionMetric? m) =>
        MetricSet.Default.NewDistributionMetric(name, sync, bucketer, unit, description, fields, out m);

    /// <summary>Go: MustCreateNewDistributionMetric.</summary>
    public static DistributionMetric MustCreateNewDistributionMetric(string name, bool sync, IBucketer bucketer,
        MetricMetadata.Types.Units unit, string description, params Field[] fields)
    {
        if (NewDistributionMetric(name, sync, bucketer, unit, description, fields, out var m) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
        return m!;
    }

    public static GoError? NewTimerMetric(string name, IBucketer nanoBucketer, string description, Field[] fields, out TimerMetric? m) =>
        MetricSet.Default.NewTimerMetric(name, nanoBucketer, description, fields, out m);

    /// <summary>Go: MustCreateNewTimerMetric.</summary>
    public static TimerMetric MustCreateNewTimerMetric(string name, IBucketer nanoBucketer, string description, params Field[] fields)
    {
        if (NewTimerMetric(name, nanoBucketer, description, fields, out var m) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
        return m!;
    }

    /// <summary>Go: NewExponentialBucketer.</summary>
    public static ExponentialBucketer NewExponentialBucketer(long numFiniteBuckets, ulong width, double scale, double growth) =>
        new(numFiniteBuckets, width, scale, growth);

    /// <summary>
    /// Go: NewDurationBucketer. Buckets suited to nanosecond durations
    /// between minDurationNs and maxDurationNs.
    /// </summary>
    public static IBucketer NewDurationBucketer(long numFiniteBuckets, long minDurationNs, long maxDurationNs)
    {
        const int minBuckets = 3;
        if (numFiniteBuckets < minBuckets)
        {
            throw new InvalidOperationException($"duration bucketer must have at least {minBuckets} buckets, got {numFiniteBuckets}");
        }
        long minNs = minDurationNs;
        double exponentCoversNs = (double)(maxDurationNs - (numFiniteBuckets - minBuckets) * minNs) / minNs;
        double exponent = GoMath.Log(exponentCoversNs) / GoMath.Log(numFiniteBuckets - minBuckets);
        minNs = GoMath.Int64(minNs / exponent);
        return new ExponentialBucketer(numFiniteBuckets, (ulong)minNs, minNs, exponent);
    }

    public static void EmitMetricUpdate() => MetricSet.Default.EmitMetricUpdate();

    public static void EmitMetricUpdateWithTimeout(long timeoutNs) => MetricSet.Default.EmitMetricUpdateWithTimeout(timeoutNs);

    public static GoError? GetSnapshot(SnapshotOptions options, out MetricSnapshot? snapshot) =>
        MetricSet.Default.GetSnapshot(options, out snapshot);

    public static Action StartStage(InitStage stage) => MetricSet.Default.StartStage(stage);

    public static GoError? StartProfilingMetrics(ProfilingMetricsOptions opts) => MetricSet.Default.StartProfilingMetrics(opts);

    public static void StopProfilingMetrics() => MetricSet.Default.StopProfilingMetrics();

    public static GoError? ParseCollectionStats(string line, out CollectionStats? stats) => CollectionStats.Parse(line, out stats);
}
