// Port of the data types in pkg/prometheus/prometheus.go: metrics, numbers,
// histograms, data points, snapshots, and export options. Snapshot times use
// Timestamp, which keeps Go's nanosecond precision and time zone text.

using System.Globalization;
using System.Text;
using Gvx.Fmt;

namespace Gvx.Prometheus;

/// <summary>A Prometheus metric type (Go: prometheus.Type).</summary>
public enum MetricType : long
{
    Untyped = 0,
    Gauge = 1,
    Counter = 2,
    Histogram = 3,
}

/// <summary>Prometheus metric metadata.</summary>
public sealed class Metric
{
    /// <summary>The Prometheus metric name.</summary>
    public string Name { get; set; } = "";

    /// <summary>The metric type.</summary>
    public MetricType Type { get; set; }

    /// <summary>Optional help text.</summary>
    public string Help { get; set; } = "";

    /// <summary>Go struct equality (*a == *b).</summary>
    public bool SameAs(Metric other) => Name == other.Name && Type == other.Type && Help == other.Help;

    /// <summary>fmt %+v of the struct value: {Name:x Type:1 Help:y}.</summary>
    public string GoValueString() => $"{{Name:{Name} Type:{(long)Type} Help:{Help}}}";
}

/// <summary>
/// A numerical value, held as either an integer or a float. At export time
/// it is written as a float in Prometheus format.
/// </summary>
public struct Number : IEquatable<Number>
{
    /// <summary>The float value; mutually exclusive with Int.</summary>
    public double Float;

    /// <summary>The integer value; mutually exclusive with Float.</summary>
    public long Int;

    public Number(long i)
    {
        Int = i;
    }

    public Number(double f)
    {
        Float = f;
    }

    /// <summary>Go's math.NaN(): the quiet NaN with payload 1.</summary>
    internal static readonly double GoNaN = BitConverter.UInt64BitsToDouble(0x7FF8000000000001);

    /// <summary>NewInt: an integer Number.</summary>
    public static Number NewInt(long val) => new(val);

    /// <summary>
    /// NewFloat: a floating-point Number. As in Go, every NaN becomes
    /// math.NaN() and both zeros become the zero Number.
    /// </summary>
    public static Number NewFloat(double val)
    {
        if (double.IsNaN(val))
        {
            return new Number(GoNaN);
        }
        return val == 0 ? default : new Number(val);
    }

    /// <summary>
    /// Reports whether this number is an integer: Float is zero, or Float is
    /// a finite value equal to its rounding inside the int64 range.
    /// </summary>
    public readonly bool IsInteger()
    {
        if (Float == 0)
        {
            return true;
        }
        if (double.IsNaN(Float) || double.IsInfinity(Float))
        {
            return false;
        }
        return Float < 9223372036854775807.0 && Float > -9223372036854775808.0 && Math.Round(Float, MidpointRounding.AwayFromZero) == Float;
    }

    /// <summary>The value as a float, whichever way it is stored.</summary>
    public readonly double ToFloat() => Int != 0 ? Int : Float;

    /// <summary>Reports whether both numbers are floats or both are integers.</summary>
    public readonly bool SameType(in Number other) => Float == other.Float || Int == other.Int;

    /// <summary>Reports whether this number is greater. Throws if the types differ.</summary>
    public readonly bool GreaterThan(in Number other)
    {
        if (!SameType(other))
        {
            throw new InvalidOperationException("tried to compare two numbers of different types");
        }
        if (IsInteger())
        {
            return Int > other.Int;
        }
        return Float > other.Float;
    }

    /// <summary>The number as Prometheus writes it (Go: Number.String).</summary>
    public override readonly string ToString()
    {
        Span<byte> buf = stackalloc byte[NumberFormat.MaxLength];
        int n = NumberFormat.Format(this, buf);
        return Encoding.UTF8.GetString(buf[..n]);
    }

    /// <summary>fmt %v of the struct value: {Float Int}.</summary>
    public readonly string GoValueString() =>
        "{" + GoFormat.FormatFloat(Float) + " " + Int.ToString(CultureInfo.InvariantCulture) + "}";

    public readonly bool Equals(Number other) => Float == other.Float && Int == other.Int;

    public override readonly bool Equals(object? obj) => obj is Number n && Equals(n);

    public override readonly int GetHashCode() => HashCode.Combine(Float, Int);

    public static bool operator ==(Number a, Number b) => a.Equals(b);

    public static bool operator !=(Number a, Number b) => !a.Equals(b);
}

/// <summary>A single histogram bucket.</summary>
public struct Bucket
{
    /// <summary>The upper bound; +Inf marks the last bucket.</summary>
    public Number UpperBound;

    /// <summary>The number of samples in this bucket (exported cumulatively).</summary>
    public ulong Samples;

    public Bucket(Number upperBound, ulong samples)
    {
        UpperBound = upperBound;
        Samples = samples;
    }
}

/// <summary>Histogram data.</summary>
public sealed class Histogram
{
    /// <summary>The sum of all samples.</summary>
    public Number Total;

    /// <summary>The smallest sample recorded.</summary>
    public Number Min;

    /// <summary>The largest sample recorded.</summary>
    public Number Max;

    /// <summary>The sum of squared deviations of all samples.</summary>
    public Number SumOfSquaredDeviations;

    /// <summary>Per-bucket data: underflow bucket first, overflow bucket last.</summary>
    public Bucket[]? Buckets;
}

/// <summary>An observation of one metric at one point in time.</summary>
public sealed class Data
{
    /// <summary>The metric the value is for.</summary>
    public Metric Metric { get; set; } = null!;

    /// <summary>Labels of this data point; merged with others at export.</summary>
    public Dictionary<string, string>? Labels { get; set; }

    /// <summary>Labels shared with other data points.</summary>
    public Dictionary<string, string>? ExternalLabels { get; set; }

    /// <summary>The value of gauges, counters, and untyped metrics.</summary>
    public Number? Number { get; set; }

    /// <summary>The value of histogram metrics.</summary>
    public Histogram? HistogramValue { get; set; }

    /// <summary>NewIntData.</summary>
    public static Data NewIntData(Metric metric, long val) => LabeledIntData(metric, null, val);

    /// <summary>LabeledIntData.</summary>
    public static Data LabeledIntData(Metric metric, Dictionary<string, string>? labels, long val) =>
        new() { Metric = metric, Labels = labels, Number = global::Gvx.Prometheus.Number.NewInt(val) };

    /// <summary>NewFloatData.</summary>
    public static Data NewFloatData(Metric metric, double val) => LabeledFloatData(metric, null, val);

    /// <summary>LabeledFloatData.</summary>
    public static Data LabeledFloatData(Metric metric, Dictionary<string, string>? labels, double val) =>
        new() { Metric = metric, Labels = labels, Number = global::Gvx.Prometheus.Number.NewFloat(val) };

    /// <summary>Sets ExternalLabels and returns this Data.</summary>
    public Data SetExternalLabels(Dictionary<string, string>? externalLabels)
    {
        ExternalLabels = externalLabels;
        return this;
    }
}

/// <summary>Options that control how metric data is exported.</summary>
public struct ExportOptions
{
    /// <summary>Prepended as comment lines before any metric data.</summary>
    public string? CommentHeader;

    /// <summary>
    /// Metric names whose help and type comments were written. Modified in
    /// place; share it to avoid repeating preambles across writes.
    /// </summary>
    public Dictionary<string, bool>? MetricsWritten;
}

/// <summary>Options that control how one Snapshot is exported.</summary>
public struct SnapshotExportOptions
{
    /// <summary>Prepended to all metric names.</summary>
    public string? ExporterPrefix;

    /// <summary>Added as labels to all metric values.</summary>
    public Dictionary<string, string>? ExtraLabels;
}

/// <summary>The values of all metrics at one point in time.</summary>
public sealed class Snapshot
{
    private static long s_nextSeq;

    /// <summary>
    /// Creation order. Go sorts snapshots by heap address; the port sorts by
    /// creation order instead.
    /// </summary>
    internal readonly long Seq = Interlocked.Increment(ref s_nextSeq);

    /// <summary>When the snapshot was taken.</summary>
    public Timestamp When { get; set; }

    /// <summary>The data points; each (Metric, Labels) pair at most once.</summary>
    public List<Data> Data { get; } = [];

    /// <summary>NewSnapshot: a snapshot taken now.</summary>
    public static Snapshot NewSnapshot() => new() { When = Timestamp.Now() };

    /// <summary>Adds data points and returns this snapshot.</summary>
    public Snapshot Add(params ReadOnlySpan<Data> data)
    {
        Data.AddRange(data);
        return this;
    }
}

/// <summary>
/// A Go time.Time value: Unix seconds and nanoseconds plus the zone offset
/// and name that its String method prints. It has no monotonic reading.
/// </summary>
public readonly struct Timestamp : IEquatable<Timestamp>, IComparable<Timestamp>
{
    /// <summary>Go's zero time, 0001-01-01 00:00:00 UTC.</summary>
    public static readonly Timestamp GoZero = new(-62135596800, 0, 0, "UTC");

    public Timestamp(long unixSeconds, int nanoseconds, int offsetSeconds = 0, string? zone = "UTC")
    {
        UnixSeconds = unixSeconds;
        Nanoseconds = nanoseconds;
        OffsetSeconds = offsetSeconds;
        Zone = zone;
    }

    /// <summary>Seconds since the Unix epoch.</summary>
    public long UnixSeconds { get; }

    /// <summary>Nanoseconds within the second, in [0, 1e9).</summary>
    public int Nanoseconds { get; }

    /// <summary>The zone offset east of UTC, in seconds.</summary>
    public int OffsetSeconds { get; }

    /// <summary>The zone abbreviation, or null or empty to print the offset.</summary>
    public string? Zone { get; }

    /// <summary>The current time in UTC.</summary>
    public static Timestamp Now()
    {
        long ticks = DateTime.UtcNow.Ticks - DateTime.UnixEpoch.Ticks;
        return FromUnixNano(ticks * 100);
    }

    /// <summary>A UTC time from nanoseconds since the epoch.</summary>
    public static Timestamp FromUnixNano(long ns) =>
        new(Math.DivRem(ns, 1_000_000_000L, out long rem) - (rem < 0 ? 1 : 0), (int)(rem < 0 ? rem + 1_000_000_000L : rem));

    /// <summary>time.Time.UnixMilli.</summary>
    public long UnixMilli() => UnixSeconds * 1000 + Nanoseconds / 1_000_000;

    /// <summary>time.Time.Add for a nanosecond duration.</summary>
    public Timestamp AddNanoseconds(long d)
    {
        long sec = UnixSeconds + d / 1_000_000_000L;
        long nsec = Nanoseconds + d % 1_000_000_000L;
        if (nsec >= 1_000_000_000L)
        {
            sec++;
            nsec -= 1_000_000_000L;
        }
        else if (nsec < 0)
        {
            sec--;
            nsec += 1_000_000_000L;
        }
        return new Timestamp(sec, (int)nsec, OffsetSeconds, Zone);
    }

    /// <summary>time.Time.After.</summary>
    public bool After(Timestamp u) => UnixSeconds > u.UnixSeconds || (UnixSeconds == u.UnixSeconds && Nanoseconds > u.Nanoseconds);

    /// <summary>time.Time.Before.</summary>
    public bool Before(Timestamp u) => UnixSeconds < u.UnixSeconds || (UnixSeconds == u.UnixSeconds && Nanoseconds < u.Nanoseconds);

    public int CompareTo(Timestamp other) => After(other) ? 1 : Before(other) ? -1 : 0;

    public bool Equals(Timestamp other) => UnixSeconds == other.UnixSeconds && Nanoseconds == other.Nanoseconds;

    public override bool Equals(object? obj) => obj is Timestamp t && Equals(t);

    public override int GetHashCode() => HashCode.Combine(UnixSeconds, Nanoseconds);

    public static bool operator ==(Timestamp a, Timestamp b) => a.Equals(b);

    public static bool operator !=(Timestamp a, Timestamp b) => !a.Equals(b);

    public static bool operator <(Timestamp a, Timestamp b) => a.Before(b);

    public static bool operator >(Timestamp a, Timestamp b) => a.After(b);

    public static bool operator <=(Timestamp a, Timestamp b) => !a.After(b);

    public static bool operator >=(Timestamp a, Timestamp b) => !a.Before(b);

    /// <summary>
    /// time.Time.String: "2006-01-02 15:04:05.999999999 -0700 MST", for years
    /// 1 to 9999.
    /// </summary>
    public override string ToString()
    {
        var sb = new StringBuilder(48);
        AppendTo(sb);
        return sb.ToString();
    }

    private void AppendTo(StringBuilder sb)
    {
        Span<byte> buf = stackalloc byte[40];
        int n = FormatFixed(buf);
        foreach (byte b in buf[..n])
        {
            sb.Append((char)b);
        }
        if (!string.IsNullOrEmpty(Zone))
        {
            sb.Append(Zone);
        }
        else
        {
            Span<byte> z = stackalloc byte[5];
            OffsetText(z, OffsetSeconds);
            foreach (byte b in z)
            {
                sb.Append((char)b);
            }
        }
    }

    /// <summary>
    /// Writes the date, clock, fraction, and numeric offset followed by a
    /// space: everything before the zone name. Returns the bytes written.
    /// </summary>
    internal int FormatFixed(Span<byte> buf)
    {
        DateTime dt = DateTime.UnixEpoch.AddSeconds(UnixSeconds + OffsetSeconds);
        int i = 0;
        i += Digits(buf[i..], dt.Year, 4);
        buf[i++] = (byte)'-';
        i += Digits(buf[i..], dt.Month, 2);
        buf[i++] = (byte)'-';
        i += Digits(buf[i..], dt.Day, 2);
        buf[i++] = (byte)' ';
        i += Digits(buf[i..], dt.Hour, 2);
        buf[i++] = (byte)':';
        i += Digits(buf[i..], dt.Minute, 2);
        buf[i++] = (byte)':';
        i += Digits(buf[i..], dt.Second, 2);
        if (Nanoseconds != 0)
        {
            buf[i++] = (byte)'.';
            int frac = Nanoseconds;
            int digits = 9;
            while (frac % 10 == 0)
            {
                frac /= 10;
                digits--;
            }
            i += Digits(buf[i..], frac, digits);
        }
        buf[i++] = (byte)' ';
        OffsetText(buf[i..], OffsetSeconds);
        i += 5;
        buf[i++] = (byte)' ';
        return i;
    }

    // Go's -0700 layout: sign, two-digit hours, two-digit minutes.
    internal static void OffsetText(Span<byte> buf, int offsetSeconds)
    {
        int zone = offsetSeconds / 60;
        buf[0] = (byte)(zone < 0 ? '-' : '+');
        zone = Math.Abs(zone);
        Digits(buf[1..], zone / 60, 2);
        Digits(buf[3..], zone % 60, 2);
    }

    private static int Digits(Span<byte> buf, int v, int width)
    {
        for (int k = width - 1; k >= 0; k--)
        {
            buf[k] = (byte)('0' + v % 10);
            v /= 10;
        }
        return width;
    }
}
