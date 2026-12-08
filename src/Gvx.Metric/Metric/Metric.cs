// Port of pkg/metric/metric.go (registration, uint64 metrics, snapshots,
// metric update emission, and initialization stages) and
// pkg/metric/metric_unsafe.go.
//
// Go keeps one global metric set. MetricSet holds that state so tests can
// build fresh sets; the static Metric class forwards to MetricSet.Default.
// GetSnapshot returns a neutral MetricSnapshot instead of a
// prometheus.Snapshot until pkg/prometheus is ported.

using System.Runtime.CompilerServices;
using Google.Protobuf.WellKnownTypes;
using Gvx.Errors;
using Gvx.Metric.Proto;
using Gvx.Proto;
using EC = Gvx.Eventchannel.Eventchannel;
using IEventEmitter = Gvx.Eventchannel.IEmitter;

namespace Gvx.Metric;

/// <summary>Metadata for a uint64 metric (Go: metric.Uint64Metadata).</summary>
public sealed record Uint64Metadata
{
    public bool Cumulative { get; init; }
    public bool Sync { get; init; }
    public MetricMetadata.Types.Units Unit { get; init; }
    public string Description { get; init; } = "";
    public Field[] Fields { get; init; } = [];
}

/// <summary>Returns a custom metric's value for one field combination.</summary>
public delegate ulong Uint64ValueFunc(ReadOnlySpan<FieldValue> fieldValues);

/// <summary>Receives one non-zero value of a metric with fields.</summary>
internal delegate void NonZeroVisitor(ReadOnlySpan<FieldValue> fieldValues, ulong value);

/// <summary>The name of a Sentry initialization stage (Go: metric.InitStage).</summary>
public readonly record struct InitStage(string Name)
{
    public static readonly InitStage RestoreConfig = new("restore_config");
    public static readonly InitStage ExecConfig = new("exec_config");
    public static readonly InitStage Restore = new("restore");
    public static readonly InitStage CreateProcess = new("create_process");
    public static readonly InitStage TaskStart = new("task_start");

    /// <summary>Every allowed stage, in order (Go: allStages).</summary>
    internal static readonly InitStage[] All = [RestoreConfig, ExecConfig, Restore, CreateProcess, TaskStart];

    public override string ToString() => Name;
}

/// <summary>A uint64 counter or gauge, optionally broken down by fields (Go: metric.Uint64Metric).</summary>
public sealed class Uint64Metric
{
    internal readonly string Name;
    private ulong[] _fields = [];
    private FieldMapper _mapper;

    internal Uint64Metric(string name) => Name = name;

    internal void Bind(FieldMapper mapper)
    {
        _mapper = mapper;
        _fields = new ulong[mapper.NumKeys];
    }

    /// <summary>Returns the value for the given fields.</summary>
    public ulong Value(params ReadOnlySpan<FieldValue> fieldValues) =>
        Volatile.Read(ref _fields[_mapper.Lookup(fieldValues)]);

    /// <summary>Adds 1.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Increment(params ReadOnlySpan<FieldValue> fieldValues) => IncrementBy(1, fieldValues);

    /// <summary>Subtracts 1.</summary>
    public void Decrement(params ReadOnlySpan<FieldValue> fieldValues) => IncrementBy(0xFFFFFFFFFFFFFFFF, fieldValues);

    /// <summary>Adds v; a two's-complement value subtracts.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void IncrementBy(ulong v, params ReadOnlySpan<FieldValue> fieldValues) =>
        Interlocked.Add(ref _fields[_mapper.Lookup(fieldValues)], v);

    /// <summary>Sets the value.</summary>
    public void Set(ulong v, params ReadOnlySpan<FieldValue> fieldValues) =>
        Volatile.Write(ref _fields[_mapper.Lookup(fieldValues)], v);

    /// <summary>Go: Uint64Metric.forEachNonZero.</summary>
    internal void ForEachNonZero(NonZeroVisitor f)
    {
        long n = _mapper.NumKeys;
        if (_mapper.Fields.Length == 0)
        {
            ulong v = Volatile.Read(ref _fields[0]);
            if (v != 0)
            {
                f([], v);
            }
            return;
        }
        FieldValue[]? fieldValues = null;
        for (long k = 0; k < n; k++)
        {
            ulong v = Volatile.Read(ref _fields[k]);
            if (v == 0)
            {
                continue;
            }
            fieldValues ??= new FieldValue[_mapper.Fields.Length];
            _mapper.KeyToMultiFieldInPlace(k, fieldValues);
            f(fieldValues, v);
        }
    }
}

/// <summary>A registered uint64 metric (Go: customUint64Metric).</summary>
internal sealed class CustomUint64Metric
{
    public required MetricMetadata Metadata;
    public required SnapshotMetric SnapshotMetric;
    public required Field[] Fields;
    public required FieldMapper Mapper;
    public required Uint64ValueFunc Value;
    public Action<NonZeroVisitor>? ForEachNonZero;
}

/// <summary>Go: stageTiming. Times are Unix nanoseconds; null is Go's zero time.</summary>
internal readonly record struct StageTiming(InitStage Stage, long? Started, long? Ended)
{
    public bool InProgress => Started is not null && Ended is null;
}

/// <summary>Go: metricValues.</summary>
internal sealed class MetricValues
{
    /// <summary>Per metric: a scalar (no fields) or one value per field key.</summary>
    public readonly Dictionary<string, (ulong Scalar, ulong[]? PerField)> Uint64Metrics = [];
    public readonly Dictionary<string, ulong[]?[]> DistributionMetrics = [];
    public readonly Dictionary<string, ulong[]> DistributionTotalSamples = [];
    public readonly Dictionary<string, DistributionStatisticsSnapshot[]> DistributionStatistics = [];
    public StageTiming[] Stages = [];
}

/// <summary>A set of registered metrics (Go: metricSet plus the package globals).</summary>
public sealed class MetricSet
{
    private static readonly Lazy<MetricSet> s_default = new(() =>
    {
        var s = new MetricSet(EC.DefaultEmitter);
        s.Builtins = new Metric.BuiltinMetrics(s);
        return s;
    });

    /// <summary>The metrics Go registers at init; set only on <see cref="Default"/>.</summary>
    internal Metric.BuiltinMetrics Builtins { get; private set; } = null!;

    /// <summary>The process-wide set that <see cref="Metric"/> uses (Go: allMetrics).</summary>
    public static MetricSet Default => s_default.Value;

    private readonly IEventEmitter _emitter;
    private int _initialized;
    internal MetricRegistration? Registration;
    internal readonly Dictionary<string, CustomUint64Metric> Uint64Metrics = [];
    internal readonly Dictionary<string, DistributionMetric> DistributionMetrics = [];
    internal readonly List<string> DefinedProfilingMetrics = [];
    internal readonly ProfilingState Profiling = new();

    private readonly Lock _mu = new();
    private readonly List<StageTiming> _finished = new(InitStage.All.Length);
    private StageTiming _currentStage;

    private readonly Lock _emitMu = new();
    private MetricValues? _metricsAtLastEmit;

    /// <summary>Wall clock in Unix nanoseconds (Go: time.Now). Tests replace it.</summary>
    internal Func<long> WallNow { get; set; } = () => (DateTimeOffset.UtcNow.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100;

    private ILogger? _logger;

    /// <summary>The logger for update logs; the process logger unless a test replaces it.</summary>
    internal ILogger Logger
    {
        get => _logger ?? Log.Current;
        set => _logger = value;
    }

    /// <summary>Creates an empty set that emits events to emitter.</summary>
    public MetricSet(IEventEmitter emitter) => _emitter = emitter;

    internal bool Initialized => Volatile.Read(ref _initialized) != 0;

    /// <summary>Go: metric.Initialize.</summary>
    public GoError? Initialize()
    {
        if (Initialized)
        {
            return new GoError("metric.Initialize called after metric.Initialize or metric.Disable");
        }
        var m = new MetricRegistration();
        foreach (var v in Uint64Metrics.Values)
        {
            m.Metrics.Add(v.Metadata);
        }
        foreach (var v in DistributionMetrics.Values)
        {
            m.Metrics.Add(v.Metadata);
        }
        foreach (var s in InitStage.All)
        {
            m.Stages.Add(s.Name);
        }
        Registration = m;
        if (_emitter.Emit(m, out _) is { } err)
        {
            return new GoError($"unable to emit metric initialize event: {err.Message}", err);
        }
        if (Interlocked.Exchange(ref _initialized, 1) != 0)
        {
            return new GoError("raced with another call to metric.Initialize or metric.Disable");
        }
        return null;
    }

    /// <summary>Go: metric.GetMetricRegistration.</summary>
    public GoError? GetMetricRegistration(out MetricRegistration? reg)
    {
        reg = null;
        if (!Initialized)
        {
            return Metric.ErrNotYetInitialized;
        }
        if (Registration is null)
        {
            return new GoError("metrics are disabled");
        }
        reg = Registration;
        return null;
    }

    /// <summary>Go: metric.Disable.</summary>
    public GoError? Disable()
    {
        if (Initialized)
        {
            return new GoError("metric.Disable called after metric.Initialize or metric.Disable");
        }
        if (_emitter.Emit(new MetricRegistration(), out _) is { } err)
        {
            return new GoError($"unable to emit empty metric registration event (metrics disabled): {err.Message}", err);
        }
        if (Interlocked.Exchange(ref _initialized, 1) != 0)
        {
            return new GoError("raced with another call to metric.Initialize or metric.Disable");
        }
        return null;
    }

    /// <summary>Go: nameToPrometheusName.</summary>
    internal static string NameToPrometheusName(string name) =>
        (name.StartsWith('/') ? name[1..] : name).Replace('/', '_');

    /// <summary>Go: verifyName, with the regexp ^(?:/[_\w]+)+$ checked by hand.</summary>
    internal static GoError? VerifyName(string name)
    {
        if (!name.StartsWith('/'))
        {
            return new GoError($"metric name must start with a '/': {Field.GoQuote(name)}");
        }
        bool ok = true;
        bool segmentEmpty = true;
        for (int i = 1; i < name.Length; i++)
        {
            char c = name[i];
            if (c == '/')
            {
                if (segmentEmpty)
                {
                    ok = false;
                    break;
                }
                segmentEmpty = true;
            }
            else if (c is '_' or (>= '0' and <= '9') or (>= 'a' and <= 'z') or (>= 'A' and <= 'Z'))
            {
                segmentEmpty = false;
            }
            else
            {
                ok = false;
                break;
            }
        }
        if (!ok || segmentEmpty)
        {
            return new GoError($"invalid metric name: {Field.GoQuote(name)}");
        }
        return null;
    }

    /// <summary>Go: metric.RegisterCustomUint64Metric.</summary>
    public GoError? RegisterCustomUint64Metric(string name, Uint64Metadata metadata, Uint64ValueFunc value)
    {
        if (Initialized)
        {
            return Metric.ErrInitializationDone;
        }
        if (Uint64Metrics.ContainsKey(name) || DistributionMetrics.ContainsKey(name))
        {
            return Metric.ErrNameInUse;
        }
        if (FieldMapper.Create(metadata.Fields, out var fm) is { } ferr)
        {
            return new GoError($"invalid fields: {ferr.Message}", ferr);
        }
        var md = new MetricMetadata
        {
            Name = name,
            PrometheusName = NameToPrometheusName(name),
            Description = metadata.Description,
            Cumulative = metadata.Cumulative,
            Sync = metadata.Sync,
            Type = MetricMetadata.Types.Type.Uint64,
            Units = metadata.Unit,
        };
        foreach (var f in metadata.Fields)
        {
            md.Fields.Add(f.ToProto());
        }
        Uint64Metrics[name] = new CustomUint64Metric
        {
            Metadata = md,
            SnapshotMetric = new SnapshotMetric(NameToPrometheusName(name), metadata.Description,
                metadata.Cumulative ? SnapshotMetricType.Counter : SnapshotMetricType.Gauge),
            Fields = metadata.Fields,
            Mapper = fm,
            Value = value,
        };
        return null;
    }

    /// <summary>Go: metric.NewUint64Metric.</summary>
    public GoError? NewUint64Metric(string name, Uint64Metadata metadata, out Uint64Metric? metric)
    {
        metric = null;
        if (VerifyName(name) is { } err)
        {
            return err;
        }
        var m = new Uint64Metric(name);
        if (RegisterCustomUint64Metric(name, metadata, m.Value) is { } rerr)
        {
            return rerr;
        }
        var cm = Uint64Metrics[name];
        cm.ForEachNonZero = m.ForEachNonZero;
        m.Bind(cm.Mapper);
        metric = m;
        return null;
    }

    /// <summary>Go: metric.NewDistributionMetric.</summary>
    public GoError? NewDistributionMetric(string name, bool sync, IBucketer bucketer, MetricMetadata.Types.Units unit,
        string description, Field[] fields, out DistributionMetric? metric)
    {
        metric = null;
        if (VerifyName(name) is { } err)
        {
            return err;
        }
        if (Initialized)
        {
            return Metric.ErrInitializationDone;
        }
        if (Uint64Metrics.ContainsKey(name) || DistributionMetrics.ContainsKey(name))
        {
            return Metric.ErrNameInUse;
        }
        if (bucketer is not ExponentialBucketer exp)
        {
            return new GoError($"unsupported bucketer implementation: {bucketer.GetType()}");
        }
        if (FieldMapper.Create(fields, out var fm) is { } ferr)
        {
            return ferr;
        }
        long n = bucketer.NumFiniteBuckets();
        var md = new MetricMetadata
        {
            Name = name,
            PrometheusName = NameToPrometheusName(name),
            Description = description,
            Cumulative = false,
            Sync = sync,
            Type = MetricMetadata.Types.Type.Distribution,
            Units = unit,
        };
        foreach (var f in fields)
        {
            md.Fields.Add(f.ToProto());
        }
        for (long i = 0; i <= n; i++)
        {
            md.DistributionBucketLowerBounds.Add(bucketer.LowerBound(i));
        }
        var d = new DistributionMetric(exp, fm, md,
            new SnapshotMetric(NameToPrometheusName(name), description, SnapshotMetricType.Histogram));
        DistributionMetrics[name] = d;
        metric = d;
        return null;
    }

    /// <summary>Go: metric.NewTimerMetric.</summary>
    public GoError? NewTimerMetric(string name, IBucketer nanoBucketer, string description, Field[] fields, out TimerMetric? metric)
    {
        metric = null;
        if (NewDistributionMetric(name, false, nanoBucketer, MetricMetadata.Types.Units.Nanoseconds, description, fields, out var d) is { } err)
        {
            return err;
        }
        metric = new TimerMetric(d!);
        return null;
    }

    /// <summary>Go: metricSet.Values.</summary>
    internal MetricValues Values()
    {
        var vals = new MetricValues();
        lock (_mu)
        {
            vals.Stages = [.. _finished];
        }
        FieldValue[]? tmp = null;
        foreach (var (k, v) in Uint64Metrics)
        {
            if (v.Fields.Length == 0)
            {
                vals.Uint64Metrics[k] = (v.Value([]), null);
                continue;
            }
            long n = v.Mapper.NumKeys;
            var perKey = new ulong[n];
            if (v.ForEachNonZero is not null)
            {
                var mapper = v.Mapper;
                v.ForEachNonZero((fv, val) => perKey[mapper.Lookup(fv)] = val);
            }
            else
            {
                if (tmp is null || tmp.Length < v.Fields.Length)
                {
                    tmp = new FieldValue[v.Fields.Length];
                }
                var fieldValues = tmp.AsSpan(0, v.Fields.Length);
                for (long key = 0; key < n; key++)
                {
                    v.Mapper.KeyToMultiFieldInPlace(key, fieldValues);
                    perKey[key] = v.Value(fieldValues);
                }
            }
            vals.Uint64Metrics[k] = (0, perKey);
        }
        foreach (var (name, metric) in DistributionMetrics)
        {
            int keys = metric.Samples.Length;
            var values = new ulong[]?[keys];
            var totals = new ulong[keys];
            var stats = new DistributionStatisticsSnapshot[keys];
            for (int key = 0; key < keys; key++)
            {
                var snap = SnapshotDistribution(metric.Samples[key]);
                ulong total = 0;
                foreach (ulong b in snap)
                {
                    total += b;
                }
                if (total != 0)
                {
                    totals[key] = total;
                    stats[key] = metric.Statistics[key].Load();
                    values[key] = snap;
                }
            }
            vals.DistributionMetrics[name] = values;
            vals.DistributionTotalSamples[name] = totals;
            vals.DistributionStatistics[name] = stats;
        }
        return vals;
    }

    /// <summary>Go: snapshotDistribution.</summary>
    private static ulong[] SnapshotDistribution(ulong[] samples)
    {
        var s = new ulong[samples.Length];
        for (int i = 0; i < samples.Length; i++)
        {
            s[i] = Volatile.Read(ref samples[i]);
        }
        return s;
    }

    /// <summary>Go: metric.EmitMetricUpdate. Emits metrics changed since the last call.</summary>
    public void EmitMetricUpdate()
    {
        lock (_emitMu)
        {
            var snapshot = Values();
            var last = _metricsAtLastEmit;
            var m = new MetricUpdate();
            foreach (var (k, v) in snapshot.Uint64Metrics)
            {
                bool ok = false;
                (ulong Scalar, ulong[]? PerField) prev = default;
                if (last is not null)
                {
                    ok = last.Uint64Metrics.TryGetValue(k, out prev);
                }
                if (v.PerField is null)
                {
                    if (ok && prev.Scalar == v.Scalar)
                    {
                        continue;
                    }
                    m.Metrics.Add(new MetricValue { Name = k, Uint64Value = v.Scalar });
                    continue;
                }
                for (long key = 0; key < v.PerField.Length; key++)
                {
                    ulong val = v.PerField[key];
                    if ((!ok && val == 0) || (ok && prev.PerField![key] == val))
                    {
                        continue;
                    }
                    var mv = new MetricValue { Name = k, Uint64Value = val };
                    if (Uint64Metrics[k].Mapper.KeyToMultiField(key) is { } fv)
                    {
                        mv.FieldValues.Add(fv);
                    }
                    m.Metrics.Add(mv);
                }
            }
            foreach (var (name, dist) in snapshot.DistributionTotalSamples)
            {
                ulong[]? prev = null;
                bool ok = last is not null && last.DistributionTotalSamples.TryGetValue(name, out prev);
                for (int key = 0; key < dist.Length; key++)
                {
                    ulong current = dist[key];
                    if (current == 0)
                    {
                        continue;
                    }
                    if (ok && prev![key] == current)
                    {
                        continue;
                    }
                    ulong[]?[]? oldSamples = null;
                    last?.DistributionMetrics.TryGetValue(name, out oldSamples);
                    ulong[] newSamples;
                    var currentSamples = snapshot.DistributionMetrics[name][key]!;
                    if (oldSamples is not null && oldSamples[key] is { } old)
                    {
                        newSamples = new ulong[currentSamples.Length];
                        for (int i = 0; i < newSamples.Length; i++)
                        {
                            newSamples[i] = currentSamples[i] - old[i];
                        }
                    }
                    else
                    {
                        newSamples = currentSamples;
                    }
                    var samples = new Samples();
                    samples.NewSamples.Add(newSamples);
                    var mv = new MetricValue { Name = name, DistributionValue = samples };
                    if (DistributionMetrics[name].FieldsToKey.KeyToMultiField(key) is { } fv)
                    {
                        mv.FieldValues.Add(fv);
                    }
                    m.Metrics.Add(mv);
                }
            }
            int lastStages = last?.Stages.Length ?? 0;
            for (int s = lastStages; s < snapshot.Stages.Length; s++)
            {
                var st = snapshot.Stages[s];
                m.StageTiming.Add(new Proto.StageTiming
                {
                    Stage = st.Stage.Name,
                    Started = ToTimestamp(st.Started),
                    Ended = ToTimestamp(st.Ended),
                });
            }
            _metricsAtLastEmit = snapshot;
            if (m.Metrics.Count == 0 && m.StageTiming.Count == 0)
            {
                return;
            }
            if (Logger.IsLogging(LogLevel.Debug))
            {
                LogUpdate(m);
            }
            if (_emitter.Emit(m, out _) is { } err)
            {
                Logger.Warningf($"Unable to emit metrics: {err.Message}");
            }
        }
    }

    /// <summary>Go: Timestamp{Seconds: t.Unix(), Nanos: t.Nanosecond()}; the zero time maps to Go's year 1.</summary>
    private static Timestamp ToTimestamp(long? unixNs)
    {
        if (unixNs is not long ns)
        {
            // Go's zero time.Time is January 1, year 1 UTC.
            return new Timestamp { Seconds = -62135596800, Nanos = 0 };
        }
        long sec = Math.DivRem(ns, 1_000_000_000, out long rem);
        if (rem < 0)
        {
            sec--;
            rem += 1_000_000_000;
        }
        return new Timestamp { Seconds = sec, Nanos = (int)rem };
    }

    /// <summary>The debug log of EmitMetricUpdate.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void LogUpdate(MetricUpdate m)
    {
        // Go sorts with sort.Slice, which is not stable; a stable sort is one outcome.
        var sorted = m.Metrics.OrderBy(x => x.Name, StringComparer.Ordinal).ToList();
        m.Metrics.Clear();
        m.Metrics.Add(sorted);
        Logger.Debugf($"Emitting metrics:");
        foreach (var metric in m.Metrics)
        {
            string valueStr = metric.ValueCase switch
            {
                MetricValue.ValueOneofCase.Uint64Value => metric.Uint64Value.ToString(System.Globalization.CultureInfo.InvariantCulture),
                MetricValue.ValueOneofCase.DistributionValue => "new distribution samples: " + ProtoText.Marshal(metric.DistributionValue),
                _ => "unsupported type",
            };
            if (metric.FieldValues.Count > 0)
            {
                MetricMetadata? found = null;
                if (Uint64Metrics.TryGetValue(metric.Name, out var um))
                {
                    found = um.Metadata;
                }
                else if (DistributionMetrics.TryGetValue(metric.Name, out var dm))
                {
                    found = dm.Metadata;
                }
                if (found is null || found.Fields.Count != metric.FieldValues.Count)
                {
                    Logger.Debugf($"{metric.Name}[{string.Join(' ', metric.FieldValues)}] (cannot find metric definition!): {valueStr}");
                    continue;
                }
                var sb = new System.Text.StringBuilder();
                for (int i = 0; i < metric.FieldValues.Count; i++)
                {
                    if (i > 0)
                    {
                        sb.Append(',');
                    }
                    sb.Append(found.Fields[i].FieldName).Append('=').Append(metric.FieldValues[i]);
                }
                Logger.Debugf($"  Metric {metric.Name}[{sb}]: {valueStr}");
            }
            else
            {
                Logger.Debugf($"  Metric {metric.Name}: {valueStr}");
            }
        }
        foreach (var stage in m.StageTiming)
        {
            long d = (stage.Ended.Seconds - stage.Started.Seconds) * 1_000_000_000 + (long)(stage.Ended.Nanos - stage.Started.Nanos);
            Logger.Debugf($"Stage {stage.Stage} took {new Time.Duration(d)}");
        }
    }

    /// <summary>
    /// Go: metric.EmitMetricUpdateWithTimeout. Waits up to timeoutNs; the
    /// update may still be emitted afterwards.
    /// </summary>
    public void EmitMetricUpdateWithTimeout(long timeoutNs)
    {
        var t = Task.Run(EmitMetricUpdate);
        t.Wait(TimeSpan.FromTicks(Math.Max(timeoutNs, 0) / 100));
    }

    /// <summary>
    /// Go: metric.GetSnapshot, returning neutral data instead of a
    /// prometheus.Snapshot. Zero counters and empty distributions are skipped.
    /// </summary>
    public GoError? GetSnapshot(SnapshotOptions options, out MetricSnapshot? snapshot)
    {
        snapshot = null;
        if (!Initialized)
        {
            return Metric.ErrNotYetInitialized;
        }
        var values = Values();
        var snap = new MetricSnapshot();
        foreach (var (k, v) in values.Uint64Metrics)
        {
            var m = Uint64Metrics[k];
            if (options.Filter is not null && !options.Filter(m.SnapshotMetric))
            {
                continue;
            }
            if (v.PerField is null)
            {
                if (m.Metadata.Cumulative && v.Scalar == 0)
                {
                    continue;
                }
                snap.Data.Add(new SnapshotData(m.SnapshotMetric, null, (long)v.Scalar, null));
                continue;
            }
            for (long key = 0; key < v.PerField.Length; key++)
            {
                ulong val = v.PerField[key];
                if (m.Metadata.Cumulative && val == 0)
                {
                    continue;
                }
                var fv = m.Mapper.KeyToMultiField(key)!;
                var labels = new Dictionary<string, string>(fv.Length);
                for (int i = 0; i < m.Fields.Length; i++)
                {
                    labels[m.Fields[i].Name] = fv[i];
                }
                snap.Data.Add(new SnapshotData(m.SnapshotMetric, labels, (long)val, null));
            }
        }
        foreach (var (k, dists) in values.DistributionTotalSamples)
        {
            var m = DistributionMetrics[k];
            if (options.Filter is not null && !options.Filter(m.SnapshotMetric))
            {
                continue;
            }
            var samples = values.DistributionMetrics[k];
            long nb = m.ExponentialBucketer.NumFiniteBuckets();
            var stats = values.DistributionStatistics[k];
            for (int key = 0; key < dists.Length; key++)
            {
                Dictionary<string, string>? labels = null;
                if (m.FieldsToKey.NumKeys > 0)
                {
                    labels = new Dictionary<string, string>();
                    if (m.FieldsToKey.KeyToMultiField(key) is { } fv)
                    {
                        for (int i = 0; i < fv.Length; i++)
                        {
                            labels[m.Metadata.Fields[i].FieldName] = fv[i];
                        }
                    }
                }
                var current = samples[key];
                var buckets = new SnapshotBucket[nb + 2];
                ulong total = 0;
                for (long b = 0; b < nb + 2; b++)
                {
                    var upper = b == nb + 1 ? new SnapshotNumber(0, double.PositiveInfinity) : new SnapshotNumber(m.ExponentialBucketer.LowerBound(b), 0);
                    ulong s = 0;
                    if (current is not null)
                    {
                        s = current[b];
                        total += s;
                    }
                    buckets[b] = new SnapshotBucket(s, upper);
                }
                if (total == 0)
                {
                    continue;
                }
                var st = stats[key];
                snap.Data.Add(new SnapshotData(m.SnapshotMetric, labels, null,
                    new SnapshotHistogram(st.SampleSum, st.SumOfSquaredDeviations, st.Min, st.Max, buckets)));
            }
        }
        snapshot = snap;
        return null;
    }

    /// <summary>Go: metric.StartProfilingMetrics. Starts collection and writer threads.</summary>
    public GoError? StartProfilingMetrics(ProfilingMetricsOptions opts) => ProfilingRun.Start(this, opts);

    /// <summary>Go: metric.StopProfilingMetrics. Waits for the writer and logs the stats.</summary>
    public void StopProfilingMetrics() => ProfilingRun.Stop(this);

    /// <summary>
    /// Go: metric.StartStage. Starting a stage ends the one in progress; the
    /// returned action ends this stage if it is still current.
    /// </summary>
    public Action StartStage(InitStage stage)
    {
        long now = WallNow();
        lock (_mu)
        {
            if (_currentStage.InProgress)
            {
                EndStage(now);
            }
            _currentStage = new StageTiming(stage, now, null);
        }
        return () =>
        {
            long end = WallNow();
            lock (_mu)
            {
                if (_currentStage.InProgress && _currentStage.Stage == stage)
                {
                    EndStage(end);
                }
            }
        };
    }

    private void EndStage(long when)
    {
        _finished.Add(_currentStage with { Ended = when });
        _currentStage = default;
    }
}

/// <summary>Go: metric.SnapshotOptions.</summary>
public readonly record struct SnapshotOptions(Func<SnapshotMetric, bool>? Filter);

/// <summary>The kind of a snapshot metric (Go: prometheus.Type).</summary>
public enum SnapshotMetricType
{
    Counter,
    Gauge,
    Histogram,
}

/// <summary>Go: prometheus.Metric (name, help, and type only).</summary>
public sealed record SnapshotMetric(string Name, string Help, SnapshotMetricType Type);

/// <summary>Go: prometheus.Number: an integer, or a float when Float is non-zero.</summary>
public readonly record struct SnapshotNumber(long Int, double Float);

/// <summary>Go: prometheus.Bucket.</summary>
public readonly record struct SnapshotBucket(ulong Samples, SnapshotNumber UpperBound);

/// <summary>Go: prometheus.Histogram.</summary>
public sealed record SnapshotHistogram(long Total, double SumOfSquaredDeviations, long Min, long Max, SnapshotBucket[] Buckets);

/// <summary>Go: prometheus.Data: an integer value or a histogram.</summary>
public sealed record SnapshotData(SnapshotMetric Metric, IReadOnlyDictionary<string, string>? Labels, long? IntValue, SnapshotHistogram? Histogram);

/// <summary>Go: prometheus.Snapshot (data only).</summary>
public sealed class MetricSnapshot
{
    public List<SnapshotData> Data { get; } = [];
}
