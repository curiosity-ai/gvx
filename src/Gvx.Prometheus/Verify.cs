// Port of pkg/prometheus/prometheus_verify.go: verification of metric
// snapshots against metric registration data, with numbers kept in a
// compact packed form between snapshots.
//
// Go interns strings in global and per-verifier maps to save memory. That
// has no observable effect, so the port does not intern.

using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Errors;
using Gvx.Fmt;
using Gvx.Metric.Proto;
using MetricType_ = Gvx.Metric.Proto.MetricMetadata.Types.Type;

namespace Gvx.Prometheus;

public static partial class Prometheus
{
    /// <summary>The prefix reserved for metrics the metric server defines.</summary>
    public const string MetaMetricPrefix = "meta_";

    /// <summary>The maximum age of a snapshot when it is verified, in nanoseconds (10s).</summary>
    internal const long MaxExportStalenessNs = 10_000_000_000;

    public static readonly Metric ProcessCPUSecondsTotal = new() { Name = "process_cpu_seconds_total", Type = MetricType.Gauge, Help = "Total user and system CPU time spent in seconds." };
    public static readonly Metric ProcessOpenFDs = new() { Name = "process_open_fds", Type = MetricType.Gauge, Help = "Number of open file descriptors." };
    public static readonly Metric ProcessMaxFDs = new() { Name = "process_max_fds", Type = MetricType.Gauge, Help = "Maximum number of open file descriptors." };
    public static readonly Metric ProcessVirtualMemoryBytes = new() { Name = "process_virtual_memory_bytes", Type = MetricType.Gauge, Help = "Virtual memory size in bytes." };
    public static readonly Metric ProcessVirtualMemoryMaxBytes = new() { Name = "process_virtual_memory_max_bytes", Type = MetricType.Gauge, Help = "Maximum amount of virtual memory available in bytes." };
    public static readonly Metric ProcessResidentMemoryBytes = new() { Name = "process_resident_memory_bytes", Type = MetricType.Gauge, Help = "Resident memory size in bytes." };
    public static readonly Metric ProcessHeapBytes = new() { Name = "process_heap_bytes", Type = MetricType.Gauge, Help = "Process heap size in bytes." };
    public static readonly Metric ProcessStartTimeSeconds = new() { Name = "process_start_time_seconds", Type = MetricType.Gauge, Help = "Start time of the process since unix epoch in seconds." };
    public static readonly Metric ProcessThreads = new() { Name = "process_threads", Type = MetricType.Gauge, Help = "Number of OS threads in the process." };

    internal static readonly Metric[] ProcessMetrics =
    [
        ProcessCPUSecondsTotal, ProcessOpenFDs, ProcessMaxFDs, ProcessVirtualMemoryBytes, ProcessVirtualMemoryMaxBytes,
        ProcessResidentMemoryBytes, ProcessHeapBytes, ProcessStartTimeSeconds, ProcessThreads,
    ];
}

/// <summary>
/// Packed numbers: 32 bits that hold small integers and floats directly,
/// or an index into a 64-bit side table (Go: packedNumber, numberPacker).
/// </summary>
internal sealed class NumberPacker
{
    public const uint TypeField = 1u << 31;
    public const uint TypeFieldInteger = 0;
    public const uint TypeFieldFloat = TypeField;
    public const uint StorageField = 1u << 30;
    public const uint StorageFieldDirect = 0;
    public const uint StorageFieldIndirect = StorageField;
    public const uint ValueField = (1u << 30) - 1;
    public const ulong MaxDirectUint = ValueField;
    public const uint Float32ExponentField = 0x7f800000;
    public const int Float32ExponentShift = 23;
    public const uint Float32ExponentBias = 127;
    public const uint Float32FractionField = 0x7fffff;
    public const uint PackedFloatExponentField = 0x0f800000;
    public const uint PackedFloatExponentBias = 15;
    public const uint PackedFloatNaN = TypeFieldFloat | StorageFieldDirect | 0x10000000;
    public const uint PackedFloatNegInf = TypeFieldFloat | StorageFieldDirect | 0x20000000;
    public const uint PackedFloatInf = TypeFieldFloat | StorageFieldDirect | 0x30000000;

    private readonly ulong[] _data;
    private int _len;

    public NumberPacker(ulong capacity = 0) => _data = capacity == 0 ? [] : new ulong[capacity];

    public int Length => _len;

    private static bool DirectFloat(double v, out uint packedExponent, out uint fraction)
    {
        packedExponent = 0;
        fraction = 0;
        if (v >= 0.0 && (double)(float)v == v)
        {
            uint bits = BitConverter.SingleToUInt32Bits((float)v);
            uint exponent = ((bits & Float32ExponentField) >> Float32ExponentShift) - Float32ExponentBias;
            packedExponent = (exponent + PackedFloatExponentBias) << Float32ExponentShift;
            if ((packedExponent & PackedFloatExponentField) == packedExponent)
            {
                fraction = bits & Float32FractionField;
                return true;
            }
        }
        return false;
    }

    /// <summary>needsPackerStorage: 1 if the number needs a side-table slot.</summary>
    public static ulong NeedsStorage(in Number n)
    {
        if (n.Float == 0.0)
        {
            return n.Int >= 0 && n.Int <= ValueField ? 0UL : 1UL;
        }
        double v = n.Float;
        if (double.IsNaN(v) || double.IsInfinity(v))
        {
            return 0;
        }
        return DirectFloat(v, out _, out _) ? 0UL : 1UL;
    }

    /// <summary>isIndirect: 1 if the packed number lives in the side table.</summary>
    public static ulong IsIndirect(uint n) => (n & StorageField) == StorageFieldIndirect ? 1UL : 0UL;

    private uint Append(ulong v)
    {
        if (_len == _data.Length)
        {
            throw new InvalidOperationException("out of numberPacker memory");
        }
        _data[_len++] = v;
        return (uint)(_len - 1);
    }

    public uint Pack(in Number n)
    {
        if (n.Float == 0.0)
        {
            long v = n.Int;
            if (v >= 0 && (ulong)v <= MaxDirectUint)
            {
                return TypeFieldInteger | StorageFieldDirect | (uint)v;
            }
            return TypeFieldInteger | StorageFieldIndirect | Append((ulong)v);
        }
        double f = n.Float;
        if (double.IsNaN(f))
        {
            return PackedFloatNaN;
        }
        if (double.IsNegativeInfinity(f))
        {
            return PackedFloatNegInf;
        }
        if (double.IsPositiveInfinity(f))
        {
            return PackedFloatInf;
        }
        if (DirectFloat(f, out uint packedExponent, out uint fraction))
        {
            return TypeFieldFloat | StorageFieldDirect | packedExponent | fraction;
        }
        return TypeFieldFloat | StorageFieldIndirect | Append(BitConverter.DoubleToUInt64Bits(f));
    }

    public uint PackInt(long val) => Pack(new Number(val));

    public Number Unpack(uint n)
    {
        if ((n & TypeField) == TypeFieldInteger)
        {
            return (n & StorageField) == StorageFieldDirect
                ? Number.NewInt(n & ValueField)
                : Number.NewInt((long)_data[n & ValueField]);
        }
        if ((n & StorageField) == StorageFieldIndirect)
        {
            return Number.NewFloat(BitConverter.UInt64BitsToDouble(_data[n & ValueField]));
        }
        switch (n)
        {
            case PackedFloatNaN:
                return Number.NewFloat(double.NaN);
            case PackedFloatNegInf:
                return Number.NewFloat(double.NegativeInfinity);
            case PackedFloatInf:
                return Number.NewFloat(double.PositiveInfinity);
            default:
                uint exponent = ((n & PackedFloatExponentField) >> Float32ExponentShift) - PackedFloatExponentBias;
                uint bits = ((exponent + Float32ExponentBias) << Float32ExponentShift) | (n & Float32FractionField);
                return Number.NewFloat(BitConverter.UInt32BitsToSingle(bits));
        }
    }

    public long MustUnpackInt(uint n)
    {
        Number num = Unpack(n);
        if (!num.IsInteger())
        {
            throw new InvalidOperationException("not an integer");
        }
        return num.Int;
    }

    public double MustUnpackFloat(uint n)
    {
        Number num = Unpack(n);
        if (num == default)
        {
            return 0.0;
        }
        if (num.IsInteger())
        {
            throw new InvalidOperationException("not a float");
        }
        return num.Float;
    }

    /// <summary>portTo: copies a packed number into another packer.</summary>
    public uint PortTo(NumberPacker other, uint n)
    {
        if ((n & StorageField) == StorageFieldDirect)
        {
            return n;
        }
        return (n & (TypeField | StorageField)) | other.Append(_data[n & ValueField]);
    }
}

/// <summary>
/// Interns field value combinations, as Go's internedStringMap does, so
/// repeated snapshots reuse one string per combination.
/// </summary>
internal sealed class Interner
{
    public readonly StringBuilder Builder = new();
    private readonly HashSet<string> _set = new(StringComparer.Ordinal);
    private char[] _chars = new char[64];

    /// <summary>Returns the interned string equal to Builder's content.</summary>
    public string InternBuilder()
    {
        int n = Builder.Length;
        if (_chars.Length < n)
        {
            _chars = new char[Math.Max(n, _chars.Length * 2)];
        }
        Builder.CopyTo(0, _chars, 0, n);
        ReadOnlySpan<char> span = _chars.AsSpan(0, n);
        var lookup = _set.GetAlternateLookup<ReadOnlySpan<char>>();
        if (lookup.TryGetValue(span, out string? existing))
        {
            return existing;
        }
        string s = new(span);
        _set.Add(s);
        return s;
    }
}

/// <summary>The last seen data of one field combination of a histogram.</summary>
internal sealed class DistributionSnapshot(int buckets)
{
    public uint Sum;
    public uint Count;
    public uint Min;
    public uint Max;
    public uint Ssd;
    public readonly uint[] NumSamples = new uint[buckets];
}

/// <summary>Verifies one metric (Go: verifiableMetric).</summary>
internal sealed class VerifiableMetric
{
    public readonly MetricMetadata Metadata;
    public readonly Metric WantMetric;
    public readonly uint NumFields;
    public readonly Dictionary<string, HashSet<string>>? AllowedFieldValues;
    public readonly Number[]? WantBucketUpperBounds;
    public readonly Dictionary<string, uint>? LastCounterValue;
    public readonly Dictionary<string, DistributionSnapshot>? LastDistributionSnapshot;

    private VerifiableMetric(MetricMetadata metadata, Metric want, uint numFields, Dictionary<string, HashSet<string>>? allowed, Number[]? bounds)
    {
        Metadata = metadata;
        WantMetric = want;
        NumFields = numFields;
        AllowedFieldValues = allowed;
        WantBucketUpperBounds = bounds;
        if (want.Type == MetricType.Counter)
        {
            LastCounterValue = [];
        }
        if (want.Type == MetricType.Histogram)
        {
            LastDistributionSnapshot = [];
        }
    }

    internal static string TypeName(MetricType_ t) => t switch
    {
        MetricType_.Uint64 => "TYPE_UINT64",
        MetricType_.Distribution => "TYPE_DISTRIBUTION",
        _ => ((int)t).ToString(CultureInfo.InvariantCulture),
    };

    public static GoError? Create(MetricMetadata metadata, out VerifiableMetric? v)
    {
        v = null;
        string promName = metadata.PrometheusName;
        if (metadata.Name.Length == 0 || promName.Length == 0)
        {
            return new GoError("metric has no name");
        }
        foreach (Metric pm in Prometheus.ProcessMetrics)
        {
            if (promName == pm.Name)
            {
                return new GoError($"metric name {GoFormat.Quote(promName)} is reserved by Prometheus for process-level metrics");
            }
        }
        if (promName.StartsWith(Prometheus.MetaMetricPrefix, StringComparison.Ordinal))
        {
            return new GoError($"metric name {GoFormat.Quote(promName)} starts with {GoFormat.Quote("meta_")} which is a reserved prefix");
        }
        // Go converts the first byte, not the first rune, to a rune.
        Span<byte> first = stackalloc byte[4];
        Encoding.UTF8.GetBytes(promName.AsSpan(0, char.IsSurrogate(promName[0]) && promName.Length > 1 ? 2 : 1), first);
        if (!Rune.IsLower(new Rune(first[0])))
        {
            return new GoError($"invalid initial character in prometheus metric name: {GoFormat.Quote(promName)}");
        }
        foreach (Rune r in promName.EnumerateRunes())
        {
            if (!Rune.IsLower(r) && !Rune.IsDigit(r) && r.Value != '_')
            {
                return new GoError($"invalid character {r} in prometheus metric name {GoFormat.Quote(promName)}");
            }
        }
        uint numFields = (uint)metadata.Fields.Count;
        Dictionary<string, HashSet<string>>? allowed = null;
        if (numFields > 0)
        {
            allowed = new Dictionary<string, HashSet<string>>((int)numFields);
            foreach (MetricMetadata.Types.Field field in metadata.Fields)
            {
                string fieldName = field.FieldName;
                if (allowed.ContainsKey(fieldName))
                {
                    return new GoError($"field {fieldName} is defined twice");
                }
                if (field.AllowedValues.Count == 0)
                {
                    return new GoError($"field {fieldName} has no allowed values");
                }
                var values = new HashSet<string>(field.AllowedValues.Count);
                foreach (string value in field.AllowedValues)
                {
                    if (!values.Add(value))
                    {
                        return new GoError($"field {fieldName} has duplicate allowed value {GoFormat.Quote(value)}");
                    }
                }
                allowed[fieldName] = values;
            }
        }
        var want = new Metric { Name = promName, Help = metadata.Description };
        Number[]? bounds = null;
        switch (metadata.Type)
        {
            case MetricType_.Uint64:
                want.Type = metadata.Cumulative ? MetricType.Counter : MetricType.Gauge;
                break;
            case MetricType_.Distribution:
                want.Type = MetricType.Histogram;
                int numBuckets = metadata.DistributionBucketLowerBounds.Count + 1;
                if (numBuckets <= 1 || numBuckets > 256)
                {
                    return new GoError($"unsupported number of buckets: {numBuckets}");
                }
                bounds = new Number[numBuckets];
                for (int i = 0; i < numBuckets - 1; i++)
                {
                    bounds[i] = new Number(metadata.DistributionBucketLowerBounds[i]);
                }
                bounds[numBuckets - 1] = new Number(double.PositiveInfinity);
                break;
            default:
                return new GoError($"invalid type: {TypeName(metadata.Type)}");
        }
        v = new VerifiableMetric(metadata, want, numFields, allowed, bounds);
        return null;
    }

    public int NumFieldCombinations => AllowedFieldValues?.Count ?? 0;

    public GoError? Verify(Data data, HashSet<string> metricFieldsSeen, Dictionary<Data, string> dataToFieldsSeen, Interner interner)
    {
        if (!data.Metric.SameAs(WantMetric))
        {
            return new GoError($"invalid metric definition: got &{data.Metric.GoValueString()} want {WantMetric.GoValueString()}");
        }
        int numLabels = data.Labels?.Count ?? 0;
        if ((uint)numLabels != NumFields)
        {
            return new GoError($"invalid number of fields: got {numLabels} want {NumFields}");
        }
        StringBuilder fieldValues = interner.Builder.Clear();
        bool firstField = true;
        foreach (MetricMetadata.Types.Field field in Metadata.Fields)
        {
            string fieldName = field.FieldName;
            if (data.Labels is null || !data.Labels.TryGetValue(fieldName, out string? value))
            {
                return new GoError($"did not specify field {GoFormat.Quote(fieldName)}");
            }
            if (!AllowedFieldValues![fieldName].Contains(value))
            {
                return new GoError($"value {GoFormat.Quote(value)} is not allowed for field {fieldName}");
            }
            if (!firstField)
            {
                fieldValues.Append(',');
            }
            fieldValues.Append(value);
            firstField = false;
        }
        string fieldValuesStr = interner.InternBuilder();
        if (metricFieldsSeen.Contains(fieldValuesStr))
        {
            return new GoError($"combination of field values {GoFormat.Quote(fieldValuesStr)} was already seen");
        }

        bool gotNumber = data.Number is not null;
        bool gotHistogram = data.HistogramValue is not null;
        int numSpecified = (gotNumber ? 1 : 0) + (gotHistogram ? 1 : 0);
        if (numSpecified != 1)
        {
            return new GoError($"invalid number of value fields specified: {numSpecified}");
        }
        switch (Metadata.Type)
        {
            case MetricType_.Uint64:
                if (!gotNumber)
                {
                    return new GoError("expected number value for gauge or counter");
                }
                if (!data.Number!.Value.IsInteger())
                {
                    return new GoError($"integer metric got non-integer value: {data.Number.Value}");
                }
                break;
            case MetricType_.Distribution:
                if (!gotHistogram)
                {
                    return new GoError("expected histogram value for histogram");
                }
                Histogram h = data.HistogramValue!;
                int nb = h.Buckets?.Length ?? 0;
                if (nb != WantBucketUpperBounds!.Length)
                {
                    return new GoError($"invalid number of buckets: got {nb} want {WantBucketUpperBounds.Length}");
                }
                if (h.SumOfSquaredDeviations.IsInteger() && h.SumOfSquaredDeviations.Int != 0)
                {
                    return new GoError($"sum of squared deviations must be a floating-point value, got {h.SumOfSquaredDeviations.GoValueString()}");
                }
                for (int i = 0; i < nb; i++)
                {
                    Number want = WantBucketUpperBounds[i];
                    if (h.Buckets![i].UpperBound != want)
                    {
                        return new GoError($"invalid upper bound for bucket {i} (0-based): got {h.Buckets[i].UpperBound.GoValueString()} want {want.GoValueString()}");
                    }
                }
                break;
            default:
                return new GoError($"invalid metric type: {(long)WantMetric.Type}");
        }
        dataToFieldsSeen[data] = fieldValuesStr;
        metricFieldsSeen.Add(fieldValuesStr);
        return null;
    }

    public GoError? VerifyIncrement(Data data, string fieldValues, NumberPacker packer)
    {
        switch (WantMetric.Type)
        {
            case MetricType.Counter:
            {
                Number last = packer.Unpack(LastCounterValue!.GetValueOrDefault(fieldValues));
                Number cur = data.Number!.Value;
                if (!last.SameType(cur))
                {
                    return new GoError($"counter number type changed: {last} vs {cur}");
                }
                if (last.GreaterThan(cur))
                {
                    return new GoError($"counter value decreased from {last} to {cur}");
                }
                break;
            }
            case MetricType.Histogram:
            {
                if (!LastDistributionSnapshot!.TryGetValue(fieldValues, out DistributionSnapshot? last))
                {
                    last = new DistributionSnapshot(WantBucketUpperBounds!.Length);
                    LastDistributionSnapshot[fieldValues] = last;
                }
                Histogram h = data.HistogramValue!;
                long lastCount = packer.MustUnpackInt(last.Count);
                if (lastCount >= 1)
                {
                    Number lastMin = packer.Unpack(last.Min);
                    if (!lastMin.SameType(h.Min))
                    {
                        return new GoError($"minimum value type changed: {lastMin} vs {h.Min.GoValueString()}");
                    }
                    if (h.Min.GreaterThan(lastMin))
                    {
                        return new GoError($"minimum value strictly increased: from {lastMin} to {h.Min.GoValueString()}");
                    }
                    Number lastMax = packer.Unpack(last.Max);
                    if (!lastMax.SameType(h.Max))
                    {
                        return new GoError($"maximum value type changed: {lastMax} vs {h.Max.GoValueString()}");
                    }
                    if (lastMax.GreaterThan(h.Max))
                    {
                        return new GoError($"maximum value strictly decreased: from {lastMax} to {h.Max.GoValueString()}");
                    }
                }
                if (lastCount >= 2)
                {
                    double lastSSD = packer.MustUnpackFloat(last.Ssd);
                    if (h.SumOfSquaredDeviations.Float < lastSSD)
                    {
                        return new GoError($"sum of squared deviations decreased from {GoFormat.FormatFloat(lastSSD)} to {GoFormat.FormatFloat(h.SumOfSquaredDeviations.Float)}");
                    }
                }
                for (int i = 0; i < h.Buckets!.Length; i++)
                {
                    if ((ulong)packer.MustUnpackInt(last.NumSamples[i]) > h.Buckets[i].Samples)
                    {
                        return new GoError($"number of samples in bucket {i} (0-based) decreased from {packer.MustUnpackInt(last.NumSamples[i])} to {h.Buckets[i].Samples}");
                    }
                }
                break;
            }
        }
        return null;
    }

    public ulong PackerCapacityNeededForData(Data data)
    {
        switch (WantMetric.Type)
        {
            case MetricType.Counter:
                return NumberPacker.NeedsStorage(data.Number!.Value);
            case MetricType.Histogram:
                Histogram h = data.HistogramValue!;
                ulong toPack = 0;
                ulong totalSamples = 0;
                foreach (Bucket b in h.Buckets!)
                {
                    toPack += NumberPacker.NeedsStorage(new Number((long)b.Samples));
                    totalSamples += b.Samples;
                }
                toPack += NumberPacker.NeedsStorage(h.Total);
                toPack += NumberPacker.NeedsStorage(h.Min);
                toPack += NumberPacker.NeedsStorage(h.Max);
                toPack += NumberPacker.NeedsStorage(h.SumOfSquaredDeviations);
                toPack += NumberPacker.NeedsStorage(new Number((long)totalSamples));
                return toPack;
            default:
                return 0;
        }
    }

    public ulong PackerCapacityNeededForLast(HashSet<string>? metricFieldsSeen)
    {
        ulong capacity = 0;
        switch (WantMetric.Type)
        {
            case MetricType.Counter:
                foreach (var (fieldValues, last) in LastCounterValue!)
                {
                    if (metricFieldsSeen is not null && metricFieldsSeen.Contains(fieldValues))
                    {
                        continue;
                    }
                    capacity += NumberPacker.IsIndirect(last);
                }
                break;
            case MetricType.Histogram:
                foreach (var (fieldValues, d) in LastDistributionSnapshot!)
                {
                    if (metricFieldsSeen is not null && metricFieldsSeen.Contains(fieldValues))
                    {
                        continue;
                    }
                    foreach (uint b in d.NumSamples)
                    {
                        capacity += NumberPacker.IsIndirect(b);
                    }
                    capacity += NumberPacker.IsIndirect(d.Sum) + NumberPacker.IsIndirect(d.Count) + NumberPacker.IsIndirect(d.Min)
                        + NumberPacker.IsIndirect(d.Max) + NumberPacker.IsIndirect(d.Ssd);
                }
                break;
        }
        return capacity;
    }

    public void Update(Data data, string fieldValues, NumberPacker packer)
    {
        switch (WantMetric.Type)
        {
            case MetricType.Counter:
                LastCounterValue![fieldValues] = packer.Pack(data.Number!.Value);
                break;
            case MetricType.Histogram:
                DistributionSnapshot last = LastDistributionSnapshot![fieldValues];
                Histogram h = data.HistogramValue!;
                ulong count = 0;
                for (int i = 0; i < h.Buckets!.Length; i++)
                {
                    last.NumSamples[i] = packer.PackInt((long)h.Buckets[i].Samples);
                    count += h.Buckets[i].Samples;
                }
                last.Sum = packer.Pack(h.Total);
                last.Count = packer.PackInt((long)count);
                last.Min = packer.Pack(h.Min);
                last.Max = packer.Pack(h.Max);
                last.Ssd = packer.Pack(h.SumOfSquaredDeviations);
                break;
        }
    }

    public void RepackUnseen(HashSet<string>? metricFieldsSeen, NumberPacker oldPacker, NumberPacker newPacker)
    {
        switch (WantMetric.Type)
        {
            case MetricType.Counter:
                foreach (string fieldValues in LastCounterValue!.Keys)
                {
                    if (metricFieldsSeen is not null && metricFieldsSeen.Contains(fieldValues))
                    {
                        continue;
                    }
                    // Updating a value in place does not invalidate the enumeration.
                    ref uint slot = ref CollectionsMarshal.GetValueRefOrNullRef(LastCounterValue, fieldValues);
                    slot = oldPacker.PortTo(newPacker, slot);
                }
                break;
            case MetricType.Histogram:
                foreach (var (fieldValues, d) in LastDistributionSnapshot!)
                {
                    if (metricFieldsSeen is not null && metricFieldsSeen.Contains(fieldValues))
                    {
                        continue;
                    }
                    for (int i = 0; i < d.NumSamples.Length; i++)
                    {
                        d.NumSamples[i] = oldPacker.PortTo(newPacker, d.NumSamples[i]);
                    }
                    d.Sum = oldPacker.PortTo(newPacker, d.Sum);
                    d.Count = oldPacker.PortTo(newPacker, d.Count);
                    d.Min = oldPacker.PortTo(newPacker, d.Min);
                    d.Max = oldPacker.PortTo(newPacker, d.Max);
                    d.Ssd = oldPacker.PortTo(newPacker, d.Ssd);
                }
                break;
        }
    }
}

/// <summary>
/// Verifies metric snapshots against metric registration data, so a
/// compromised sandbox cannot emit bogus data. Use one per sandbox, across
/// exports, so it can check that timestamps and counters only increase.
/// </summary>
public sealed class Verifier
{
    private readonly Dictionary<string, VerifiableMetric> _knownMetrics = [];
    private readonly Lock _mu = new();
    private NumberPacker _lastPacker = new();
    private Timestamp _lastTimestamp = Timestamp.GoZero;

    // Scratch reused across calls under _mu.
    private readonly Interner _interner = new();
    private readonly Dictionary<string, HashSet<string>> _fieldsSeen = [];
    private readonly Dictionary<Data, string> _dataToFieldsSeen = new(ReferenceEqualityComparer.Instance);

    /// <summary>The clock Verify compares snapshot times with (Go: timeNow).</summary>
    internal Func<Timestamp> Now { get; set; } = Timestamp.Now;

    private Verifier()
    {
    }

    /// <summary>
    /// NewVerifier: a verifier for the given registration. Go also returns a
    /// cleanup function for its string intern map; the port needs none.
    /// </summary>
    public static GoError? Create(MetricRegistration registration, out Verifier? verifier)
    {
        verifier = null;
        var v = new Verifier();
        foreach (MetricMetadata metric in registration.Metrics)
        {
            string metricName = metric.PrometheusName;
            if (v._knownMetrics.ContainsKey(metricName))
            {
                return new GoError($"metric {GoFormat.Quote(metricName)} registered twice");
            }
            GoError? err = VerifiableMetric.Create(metric, out VerifiableMetric? vm);
            if (err is not null)
            {
                return new GoError($"metric {GoFormat.Quote(metricName)}: {err.Message}");
            }
            v._knownMetrics[metricName] = vm!;
        }
        verifier = v;
        return null;
    }

    /// <summary>
    /// Verifies a snapshot against the registration. Snapshots must come in
    /// chronological order. Throws on internal logic errors, as Go panics.
    /// </summary>
    public GoError? Verify(Snapshot snapshot)
    {
        Timestamp now = Now();
        if (snapshot.When.After(now))
        {
            return new GoError("snapshot is from the future");
        }
        Timestamp oldest = now.AddNanoseconds(-Prometheus.MaxExportStalenessNs);
        if (snapshot.When.Before(oldest))
        {
            return new GoError($"snapshot is too old; it is from {snapshot.When}, expected at least {oldest} (10s from now)");
        }

        lock (_mu)
        {
            try
            {
                return VerifyLocked(snapshot);
            }
            finally
            {
                _dataToFieldsSeen.Clear();
            }
        }
    }

    private GoError? VerifyLocked(Snapshot snapshot)
    {
        {
            // A metric absent from fieldsSeen and one with an empty set behave
            // the same, so the sets are kept and cleared.
            Dictionary<string, HashSet<string>> fieldsSeen = _fieldsSeen;
            foreach (HashSet<string> set in fieldsSeen.Values)
            {
                set.Clear();
            }
            Dictionary<Data, string> dataToFieldsSeen = _dataToFieldsSeen;
            foreach (Data data in snapshot.Data)
            {
                string metricName = data.Metric.Name;
                if (!_knownMetrics.TryGetValue(metricName, out VerifiableMetric? vm))
                {
                    return new GoError($"snapshot contains unknown metric {GoFormat.Quote(metricName)}");
                }
                if (!fieldsSeen.TryGetValue(metricName, out HashSet<string>? metricFieldsSeen))
                {
                    metricFieldsSeen = new HashSet<string>(vm.NumFieldCombinations);
                    fieldsSeen[metricName] = metricFieldsSeen;
                }
                GoError? err = vm.Verify(data, metricFieldsSeen, dataToFieldsSeen, _interner);
                if (err is not null)
                {
                    return new GoError($"metric {GoFormat.Quote(metricName)}: {err.Message}");
                }
            }

            if (_lastTimestamp.After(snapshot.When))
            {
                return new GoError($"consecutive snapshots are not chronologically ordered: last verified snapshot was exported at {_lastTimestamp}, this one is from {snapshot.When}");
            }

            NumberPacker lastPacker = _lastPacker;
            foreach (Data data in snapshot.Data)
            {
                GoError? err = _knownMetrics[data.Metric.Name].VerifyIncrement(data, dataToFieldsSeen[data], lastPacker);
                if (err is not null)
                {
                    return new GoError($"metric {GoFormat.Quote(data.Metric.Name)}: {err.Message}");
                }
            }
            ulong needed = 0;
            foreach (Data data in snapshot.Data)
            {
                needed += _knownMetrics[data.Metric.Name].PackerCapacityNeededForData(data);
            }
            foreach (var (name, metric) in _knownMetrics)
            {
                needed += metric.PackerCapacityNeededForLast(fieldsSeen.GetValueOrDefault(name));
            }
            if (needed > NumberPacker.ValueField)
            {
                return new GoError($"snapshot contains too many large numbers to fit into packer memory ({needed} numbers needing indirection)");
            }

            // All checks succeeded; nothing below may fail.
            var newPacker = new NumberPacker(needed);
            _lastTimestamp = snapshot.When;
            foreach (Data data in snapshot.Data)
            {
                _knownMetrics[data.Metric.Name].Update(data, dataToFieldsSeen[data], newPacker);
            }
            if ((ulong)newPacker.Length != needed)
            {
                foreach (var (name, metric) in _knownMetrics)
                {
                    metric.RepackUnseen(fieldsSeen.GetValueOrDefault(name), lastPacker, newPacker);
                }
            }
            if ((ulong)newPacker.Length != needed)
            {
                throw new InvalidOperationException($"did not pack the expected number of numbers in numberPacker: packed {newPacker.Length}, expected {needed}; this indicates a logic error in verifyIncrement");
            }
            _lastPacker = newPacker;
            return null;
        }
    }

    /// <summary>The metadata of every metric this verifier knows.</summary>
    public List<MetricMetadata> AllMetrics()
    {
        var metrics = new List<MetricMetadata>(_knownMetrics.Count);
        foreach (VerifiableMetric m in _knownMetrics.Values)
        {
            metrics.Add(m.Metadata);
        }
        return metrics;
    }
}
