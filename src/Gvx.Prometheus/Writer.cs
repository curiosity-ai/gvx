// Port of the export half of pkg/prometheus/prometheus.go: the exposition
// format writer, WriteInteger, WriteHex, and OrderedLabels.
//
// Go streams labels through goroutines and channels and builds metric names
// by concatenation. The port merges labels in place and keeps names as
// (prefix, name) pairs, so ReusableWriter writes without allocating. The
// output bytes and the label error behavior are the same as Go's.

using System.Buffers;
using System.Buffers.Text;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Errors;
using Gvx.Fmt;

namespace Gvx.Prometheus;

/// <summary>Package-level functions and constants of pkg/prometheus.</summary>
public static partial class Prometheus
{
    /// <summary>Label naming the sandbox.</summary>
    public const string SandboxIDLabel = "sandbox";

    /// <summary>Label naming the pod.</summary>
    public const string PodNameLabel = "pod_name";

    /// <summary>Label naming the namespace.</summary>
    public const string NamespaceLabel = "namespace_name";

    /// <summary>Label naming the iteration.</summary>
    public const string IterationIDLabel = "iteration";

    internal const int CounterWriterBufSize = 32768;

    /// <summary>
    /// WriteInteger: writes val in decimal without allocating. As in Go,
    /// long.MinValue throws (Go panics dividing by zero), and values of at
    /// least 1e18 in magnitude write no digits: the digit loop overflows.
    /// </summary>
    public static int WriteInteger(IBufferWriter<byte> w, long val)
    {
        Span<byte> buf = stackalloc byte[24];
        int n = FormatInteger(buf, val);
        w.Write(buf[..n]);
        return n;
    }

    /// <summary>WriteHex: writes val in lowercase hex without allocating.</summary>
    public static int WriteHex(IBufferWriter<byte> w, ulong val)
    {
        Span<byte> buf = stackalloc byte[16];
        int n = FormatHex(buf, val);
        w.Write(buf[..n]);
        return n;
    }

    /// <summary>Go's WriteInteger digit loop; returns the bytes written into buf.</summary>
    internal static int FormatInteger(Span<byte> buf, long val)
    {
        if (val == 0)
        {
            buf[0] = (byte)'0';
            return 1;
        }
        int i = 0;
        if (val < 0)
        {
            buf[i++] = (byte)'-';
            val = -val;
        }
        long dec = 1;
        for (; val / dec != 0; dec *= 10)
        {
        }
        for (dec /= 10; dec > 0; dec /= 10)
        {
            long digit = val / dec % 10;
            buf[i++] = (byte)('0' + digit);
        }
        return i;
    }

    internal static int FormatHex(Span<byte> buf, ulong val)
    {
        const string HexDigits = "0123456789abcdef";
        if (val == 0)
        {
            buf[0] = (byte)'0';
            return 1;
        }
        int i = 0;
        ulong hex = 16;
        for (; val / hex != 0; hex <<= 4)
        {
        }
        for (hex >>= 4; hex > 0; hex >>= 4)
        {
            buf[i++] = (byte)HexDigits[(int)(val / hex % 16)];
        }
        return i;
    }

    /// <summary>
    /// Writes one or more snapshots in Prometheus text format. Same-name
    /// metrics across snapshots are written together. Returns the bytes
    /// written and the error of the final flush, if any.
    /// </summary>
    public static GoError? Write(Stream w, ExportOptions options, Dictionary<Snapshot, SnapshotExportOptions> snapshotsToOptions, out long written)
    {
        var rw = new ReusableWriter();
        return rw.Write(w, options, snapshotsToOptions, out written);
    }

    /// <summary>
    /// OrderedLabels: merges label maps into 'key="value"' order, sorted by
    /// key except "le", which goes last. An error ends the sequence.
    /// </summary>
    public static List<LabelOrError> OrderedLabels(params Dictionary<string, string>?[] labels)
    {
        var sink = new ListLabelSink();
        var src = new LabelSources(labels);
        string? err = LabelMerger.Merge(ref src, ref sink);
        if (err is not null)
        {
            sink.List.Add(new LabelOrError("", "", new GoError(err)));
        }
        return sink.List;
    }

    private struct ListLabelSink : ILabelSink
    {
        public List<LabelOrError> List;

        public ListLabelSink() => List = [];

        public void Label(string key, string value) => List.Add(new LabelOrError(key, value, null));

        public void LeNumber(in Number value) => List.Add(new LabelOrError("le", value.ToString(), null));
    }
}

/// <summary>A key-value pair from OrderedLabels, or an error.</summary>
public readonly record struct LabelOrError(string Key, string Value, GoError? Error);

/// <summary>Formats numbers as Go's writeNumberTo does.</summary>
internal static class NumberFormat
{
    /// <summary>Enough for any value: "%f" of the largest double is 316 bytes.</summary>
    public const int MaxLength = 330;

    /// <summary>Reports whether the number's text is empty (see Prometheus.FormatInteger).</summary>
    public static bool IsEmpty(in Number n)
    {
        Span<byte> buf = stackalloc byte[MaxLength];
        return Format(n, buf) == 0;
    }

    public static int Format(in Number n, Span<byte> buf)
    {
        if (n.Int == 0 && n.Float == 0)
        {
            buf[0] = (byte)'0';
            return 1;
        }
        if (n.Int != 0)
        {
            return Prometheus.FormatInteger(buf, n.Int);
        }
        if (double.IsNegativeInfinity(n.Float))
        {
            "-Inf"u8.CopyTo(buf);
            return 4;
        }
        if (double.IsPositiveInfinity(n.Float))
        {
            "+Inf"u8.CopyTo(buf);
            return 4;
        }
        if (double.IsNaN(n.Float))
        {
            "NaN"u8.CopyTo(buf);
            return 3;
        }
        // fmt %f: six decimals, exact digits, ties to even like Go.
        if (!n.Float.TryFormat(buf, out int written, "F6", CultureInfo.InvariantCulture))
        {
            throw new InvalidOperationException("number too long");
        }
        return written;
    }
}

/// <summary>Receives merged labels.</summary>
internal interface ILabelSink
{
    void Label(string key, string value);

    void LeNumber(in Number value);
}

/// <summary>Up to four label maps plus an optional "le" number, as one input set.</summary>
internal struct LabelSources
{
    public Dictionary<string, string>? M0, M1, M2, M3;
    public int Count;
    public bool HasLe;
    public Number Le;

    public LabelSources(Dictionary<string, string>?[] maps)
    {
        if (maps.Length > 4)
        {
            throw new ArgumentException("at most four label maps", nameof(maps));
        }
        Count = maps.Length;
        M0 = Count > 0 ? maps[0] : null;
        M1 = Count > 1 ? maps[1] : null;
        M2 = Count > 2 ? maps[2] : null;
        M3 = Count > 3 ? maps[3] : null;
    }

    public readonly Dictionary<string, string>? Map(int i) => i switch
    {
        0 => M0,
        1 => M1,
        2 => M2,
        _ => M3,
    };
}

/// <summary>The merge loop of OrderedLabels, without goroutines.</summary>
internal static class LabelMerger
{
    [InlineArray(5)]
    private struct Keys
    {
        private string? _e;
    }

    [InlineArray(5)]
    private struct Flags
    {
        private bool _e;
    }

    /// <summary>
    /// Emits the labels of all sources in Go's order. Returns the Go error
    /// text, or null. Labels before the error are already emitted, as Go's
    /// channel has sent them.
    /// </summary>
    public static string? Merge<TSink>(ref LabelSources src, ref TSink sink)
        where TSink : ILabelSink, allows ref struct
    {
        int channels = src.Count + (src.HasLe ? 1 : 0);
        for (int i = 0; i < src.Count; i++)
        {
            Dictionary<string, string>? m = src.Map(i);
            if (m is not null && m.ContainsKey(""))
            {
                return "got empty-string label";
            }
        }

        // prev[i]: the last key read from channel i (sorted iteration).
        // pending[i]: the key read but not yet emitted, or null.
        Keys prev = default;
        Keys pending = default;
        Flags closed = default;
        // The "le" label: a string from a map, or the bucket number.
        string? gotLe = null;
        bool gotLeNumber = false;
        int numLeft = channels;
        while (numLeft > 0)
        {
            for (int i = 0; i < channels; i++)
            {
                if (closed[i] || pending[i] is not null)
                {
                    continue;
                }
                string? key;
                bool isLeNumber = false;
                if (i == src.Count)
                {
                    // The le map {"le": number} yields one key.
                    key = prev[i] is null ? "le" : null;
                    isLeNumber = true;
                }
                else
                {
                    key = NextKey(src.Map(i), prev[i]);
                }
                if (key is null)
                {
                    closed[i] = true;
                    numLeft--;
                    continue;
                }
                prev[i] = key;
                if (key == "le")
                {
                    if (gotLeNumber || !string.IsNullOrEmpty(gotLe))
                    {
                        return "got duplicate 'le' label";
                    }
                    if (isLeNumber)
                    {
                        // Go stores the number's text; WriteInteger writes no
                        // digits for some large integers, and an empty "le"
                        // value counts as no label.
                        gotLeNumber = !NumberFormat.IsEmpty(src.Le);
                        gotLe = "";
                    }
                    else
                    {
                        gotLe = src.Map(i)![key];
                    }
                    continue;
                }
                pending[i] = key;
            }

            string? smallest = null;
            int index = -1;
            for (int i = 0; i < channels; i++)
            {
                string? k = pending[i];
                if (k is null)
                {
                    continue;
                }
                if (smallest is null || GoFormat.CompareUtf8(k, smallest) < 0)
                {
                    smallest = k;
                    index = i;
                }
                else if (k == smallest)
                {
                    return "got duplicate label " + GoFormat.Quote(smallest);
                }
            }
            if (index == -1)
            {
                break;
            }
            sink.Label(smallest!, src.Map(index)![smallest!]);
            pending[index] = null;
        }
        if (gotLeNumber)
        {
            sink.LeNumber(src.Le);
        }
        else if (!string.IsNullOrEmpty(gotLe))
        {
            sink.Label("le", gotLe);
        }
        return null;
    }

    // The smallest key strictly greater than prev (or the smallest key).
    private static string? NextKey(Dictionary<string, string>? m, string? prev)
    {
        if (m is null)
        {
            return null;
        }
        string? best = null;
        foreach (string k in m.Keys)
        {
            if (prev is not null && GoFormat.CompareUtf8(k, prev) <= 0)
            {
                continue;
            }
            if (best is null || GoFormat.CompareUtf8(k, best) < 0)
            {
                best = k;
            }
        }
        return best;
    }
}

/// <summary>
/// Writes successive snapshots, reusing its buffers (Go: ReusableWriter).
/// Not safe for concurrent use.
/// </summary>
public sealed class ReusableWriter
{
    private byte[] _buf = new byte[Prometheus.CounterWriterBufSize + 1024];
    private int _len;
    private long _written;
    private Stream? _out;

    private readonly List<(Snapshot Snapshot, SnapshotExportOptions Options)> _snapshots = [];
    private readonly List<NamePair> _metricNames = [];
    private readonly HashSet<NamePair> _metricNamesSet = new(NamePairComparer.Instance);
    private readonly Dictionary<string, bool> _metricsWritten = [];

    private static readonly Comparison<(Snapshot Snapshot, SnapshotExportOptions Options)> s_bySeq = static (a, b) => a.Snapshot.Seq.CompareTo(b.Snapshot.Seq);

    // Cached: List.Sort(IComparer) would allocate a delegate per call.
    private static readonly Comparison<NamePair> s_byName = NamePairComparer.Instance.Compare;

    /// <summary>Writes one or more snapshots to w. Returns the error of the final flush, if any.</summary>
    public GoError? Write(Stream w, ExportOptions options, Dictionary<Snapshot, SnapshotExportOptions> snapshotsToOptions, out long written)
    {
        _len = 0;
        _written = 0;
        _out = w;
        try
        {
            return WriteAll(options, snapshotsToOptions, out written);
        }
        finally
        {
            _out = null;
            _snapshots.Clear();
            _metricNames.Clear();
            _metricNamesSet.Clear();
        }
    }

    private GoError? WriteAll(ExportOptions options, Dictionary<Snapshot, SnapshotExportOptions> snapshotsToOptions, out long written)
    {
        written = 0;
        if (snapshotsToOptions.Count == 0)
        {
            return null;
        }
        if (!string.IsNullOrEmpty(options.CommentHeader))
        {
            foreach (var line in options.CommentHeader.AsSpan().Split('\n'))
            {
                Ascii("# "u8);
                Str(options.CommentHeader.AsSpan(line));
                Byte((byte)'\n');
            }
        }
        foreach (var (s, o) in snapshotsToOptions)
        {
            _snapshots.Add((s, o));
        }
        if (_snapshots.Count == 1)
        {
            Ascii("# Writing data from snapshot containing "u8);
            Int(_snapshots[0].Snapshot.Data.Count);
            Ascii(" data points taken at "u8);
            Time(_snapshots[0].Snapshot.When);
            Ascii(".\n"u8);
        }
        else
        {
            // Go orders snapshots by address; the port uses creation order.
            _snapshots.Sort(s_bySeq);
            Ascii("# Writing data from "u8);
            Int(_snapshots.Count);
            Ascii(" snapshots:\n"u8);
            foreach (var (s, o) in _snapshots)
            {
                Ascii("#   - Snapshot with "u8);
                Int(s.Data.Count);
                Ascii(" data points taken at "u8);
                Time(s.When);
                Ascii(": "u8);
                MapText(o.ExtraLabels);
                Byte((byte)'\n');
            }
        }
        Byte((byte)'\n');
        Dictionary<string, bool> metricsWritten = options.MetricsWritten ?? ClearedMetricsWritten();
        foreach (var (s, o) in _snapshots)
        {
            string prefix = o.ExporterPrefix ?? "";
            foreach (Data d in s.Data)
            {
                var name = new NamePair(prefix, d.Metric.Name);
                if (_metricNamesSet.Add(name))
                {
                    _metricNames.Add(name);
                }
            }
        }
        _metricNames.Sort(s_byName);
        foreach (NamePair metricName in _metricNames)
        {
            foreach (var (s, o) in _snapshots)
            {
                WriteSnapshotSingleMetric(s, o, metricName, metricsWritten);
            }
        }
        Ascii("\n# End of metric data.\n"u8);
        GoError? err = Flush(final: true);
        written = _written - _len;
        return err;
    }

    private Dictionary<string, bool> ClearedMetricsWritten()
    {
        _metricsWritten.Clear();
        return _metricsWritten;
    }

    // ---------------------------------------------------------- buffering

    private GoError? Flush(bool final)
    {
        if (_len == 0)
        {
            return null;
        }
        GoError? err = null;
        try
        {
            _out!.Write(_buf, 0, _len);
        }
        catch (IOException e)
        {
            // Go ignores errors of the intermediate flushes.
            err = final ? new GoError(e.Message) : null;
        }
        _len = 0;
        return err;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private Span<byte> Reserve(int n)
    {
        if (_len + n > _buf.Length)
        {
            Grow(n);
        }
        return _buf.AsSpan(_len, n);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void Grow(int n) => Array.Resize(ref _buf, Math.Max(_buf.Length * 2, _len + n));

    // Each Go WriteString is followed by a flush check at 32 KiB.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void Commit(int n)
    {
        _len += n;
        _written += n;
        if (_len >= Prometheus.CounterWriterBufSize)
        {
            Flush(final: false);
        }
    }

    private void Ascii(ReadOnlySpan<byte> s)
    {
        s.CopyTo(Reserve(s.Length));
        Commit(s.Length);
    }

    private void Byte(byte b)
    {
        Reserve(1)[0] = b;
        Commit(1);
    }

    private void Str(ReadOnlySpan<char> s)
    {
        if (s.IsEmpty)
        {
            return;
        }
        int max = Encoding.UTF8.GetMaxByteCount(s.Length);
        int n = Encoding.UTF8.GetBytes(s, Reserve(max));
        Commit(n);
    }

    private void Int(long v)
    {
        int n = Prometheus.FormatInteger(Reserve(24), v);
        Commit(n);
    }

    private void Num(in Number n)
    {
        int w = NumberFormat.Format(n, Reserve(NumberFormat.MaxLength));
        Commit(w);
    }

    private void Time(Timestamp t)
    {
        int n = t.FormatFixed(Reserve(48));
        Commit(n);
        if (!string.IsNullOrEmpty(t.Zone))
        {
            Str(t.Zone);
        }
        else
        {
            Timestamp.OffsetText(Reserve(5), t.OffsetSeconds);
            Commit(5);
        }
    }

    // fmt %v of a map[string]string: map[k:v k2:v2] in key order.
    private void MapText(Dictionary<string, string>? m)
    {
        Ascii("map["u8);
        string? prev = null;
        for (int i = 0; i < (m?.Count ?? 0); i++)
        {
            string? best = null;
            foreach (string k in m!.Keys)
            {
                if ((prev is null || GoFormat.CompareUtf8(k, prev) > 0) && (best is null || GoFormat.CompareUtf8(k, best) < 0))
                {
                    best = k;
                }
            }
            if (i > 0)
            {
                Byte((byte)' ');
            }
            Str(best);
            Byte((byte)':');
            Str(m[best!]);
            prev = best;
        }
        Byte((byte)']');
    }

    /// <summary>writeEscapedString: escapes per Prometheus, one rune at a time as Go does.</summary>
    private void Escaped(string s, bool quoted)
    {
        if (quoted)
        {
            Byte((byte)'"');
        }
        int start = 0;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            ReadOnlySpan<byte> esc;
            switch (c)
            {
                case '"':
                    // Go's escapedQuote is the raw string `\\"`: two backslashes and a quote.
                    esc = quoted ? "\\\\\""u8 : "\""u8;
                    break;
                case '\\':
                    esc = "\\\\"u8;
                    break;
                case '\n':
                    // Go's escapedNewline is "\\\n": a backslash and a real newline.
                    esc = "\\\n"u8;
                    break;
                default:
                    continue;
            }
            Str(s.AsSpan(start, i - start));
            Ascii(esc);
            start = i + 1;
        }
        Str(s.AsSpan(start));
        if (quoted)
        {
            Byte((byte)'"');
        }
    }

    // ------------------------------------------------------------ writing

    private void WriteMetricHeader(Metric m, string prefix)
    {
        if (m.Help.Length != 0)
        {
            Ascii("# HELP "u8);
            Str(prefix);
            Str(m.Name);
            Byte((byte)' ');
            Escaped(m.Help, quoted: false);
            Byte((byte)'\n');
        }
        ReadOnlySpan<byte> metricType = m.Type switch
        {
            MetricType.Gauge => "gauge"u8,
            MetricType.Counter => "counter"u8,
            MetricType.Histogram => "histogram"u8,
            MetricType.Untyped => "untyped"u8,
            _ => default,
        };
        if (!metricType.IsEmpty)
        {
            Ascii("# TYPE "u8);
            Str(prefix);
            Str(m.Name);
            Byte((byte)' ');
            Ascii(metricType);
            Byte((byte)'\n');
        }
    }

    private void WriteMetricPreamble(Data d, string prefix, Dictionary<string, bool> metricsWritten)
    {
        if (!metricsWritten.TryGetValue(d.Metric.Name, out bool done) || !done)
        {
            // Extra newline before each preamble for aesthetic reasons.
            Byte((byte)'\n');
            WriteMetricHeader(d.Metric, prefix);
            metricsWritten[d.Metric.Name] = true;
        }
        Str(prefix);
        Str(d.Metric.Name);
    }

    private struct BufferLabelSink : ILabelSink
    {
        public ReusableWriter W;
        public bool First;

        public void Label(string key, string value)
        {
            Sep();
            W.Str(key);
            W.Byte((byte)'=');
            W.Escaped(value, quoted: true);
        }

        public void LeNumber(in Number value)
        {
            Sep();
            W.Ascii("le=\""u8);
            W.Num(value);
            W.Byte((byte)'"');
        }

        private void Sep()
        {
            if (!First)
            {
                W.Byte((byte)',');
            }
            First = false;
        }
    }

    // Returns false on a label error, after writing the labels before it.
    private bool WriteLabels(Data d, Dictionary<string, string>? extraLabels, bool hasLe, in Number le)
    {
        if ((d.Labels?.Count ?? 0) + (d.ExternalLabels?.Count ?? 0) + (extraLabels?.Count ?? 0) == 0 && !hasLe)
        {
            return true;
        }
        Byte((byte)'{');
        var src = new LabelSources { M0 = d.Labels, M1 = d.ExternalLabels, M2 = extraLabels, Count = 3, HasLe = hasLe, Le = le };
        var sink = new BufferLabelSink { W = this, First = true };
        if (LabelMerger.Merge(ref src, ref sink) is not null)
        {
            return false;
        }
        Byte((byte)'}');
        return true;
    }

    private bool WriteMetricLine(Data d, ReadOnlySpan<byte> suffix, in Number val, long whenMilli, in SnapshotExportOptions options, bool hasLe, in Number le, Dictionary<string, bool> metricsWritten)
    {
        WriteMetricPreamble(d, options.ExporterPrefix ?? "", metricsWritten);
        if (!suffix.IsEmpty)
        {
            Ascii(suffix);
        }
        if (!WriteLabels(d, options.ExtraLabels, hasLe, le))
        {
            return false;
        }
        Byte((byte)' ');
        Num(val);
        Byte((byte)' ');
        Int(whenMilli);
        Byte((byte)'\n');
        return true;
    }

    private bool WriteData(Data d, long whenMilli, in SnapshotExportOptions options, Dictionary<string, bool> metricsWritten)
    {
        switch (d.Metric.Type)
        {
            case MetricType.Untyped:
            case MetricType.Gauge:
            case MetricType.Counter:
                // Go dereferences a nil Number here and panics.
                Number value = d.Number ?? throw new NullReferenceException("nil Number");
                return WriteMetricLine(d, default, value, whenMilli, options, false, default, metricsWritten);
            case MetricType.Histogram:
                Histogram h = d.HistogramValue ?? throw new NullReferenceException("nil HistogramValue");
                Byte((byte)'\n');
                ulong numSamples = 0;
                Number samples = default;
                foreach (Bucket bucket in h.Buckets ?? [])
                {
                    numSamples += bucket.Samples;
                    samples.Int = (long)numSamples;
                    if (!WriteMetricLine(d, "_bucket"u8, samples, whenMilli, options, true, bucket.UpperBound, metricsWritten))
                    {
                        return false;
                    }
                }
                if (!WriteMetricLine(d, "_sum"u8, h.Total, whenMilli, options, false, default, metricsWritten))
                {
                    return false;
                }
                samples.Int = (long)numSamples;
                if (!WriteMetricLine(d, "_count"u8, samples, whenMilli, options, false, default, metricsWritten) ||
                    !WriteMetricLine(d, "_min"u8, h.Min, whenMilli, options, false, default, metricsWritten) ||
                    !WriteMetricLine(d, "_max"u8, h.Max, whenMilli, options, false, default, metricsWritten) ||
                    !WriteMetricLine(d, "_ssd"u8, h.SumOfSquaredDeviations, whenMilli, options, false, default, metricsWritten))
                {
                    return false;
                }
                Byte((byte)'\n');
                return true;
            default:
                // Go returns "unknown metric type"; write() ignores it.
                return false;
        }
    }

    private void WriteSnapshotSingleMetric(Snapshot s, in SnapshotExportOptions options, NamePair metricName, Dictionary<string, bool> metricsWritten)
    {
        string prefix = options.ExporterPrefix ?? "";
        if (!metricName.HasPrefix(prefix))
        {
            return;
        }
        long whenMilli = s.When.UnixMilli();
        foreach (Data d in s.Data)
        {
            if (!metricName.SuffixEquals(prefix.Length, d.Metric.Name))
            {
                continue;
            }
            if (!WriteData(d, whenMilli, options, metricsWritten))
            {
                // Go stops at the first error and ignores it.
                return;
            }
        }
    }
}

/// <summary>A metric name held as prefix plus name; compared as their concatenation.</summary>
internal readonly struct NamePair(string prefix, string name)
{
    public readonly string Prefix = prefix;
    public readonly string Name = name;

    public int Length => Prefix.Length + Name.Length;

    public char this[int i] => i < Prefix.Length ? Prefix[i] : Name[i - Prefix.Length];

    public bool HasPrefix(string p)
    {
        if (p.Length > Length)
        {
            return false;
        }
        for (int i = 0; i < p.Length; i++)
        {
            if (this[i] != p[i])
            {
                return false;
            }
        }
        return true;
    }

    // Reports whether the concatenation from offset on equals s.
    public bool SuffixEquals(int offset, string s)
    {
        if (Length - offset != s.Length)
        {
            return false;
        }
        for (int i = 0; i < s.Length; i++)
        {
            if (this[offset + i] != s[i])
            {
                return false;
            }
        }
        return true;
    }
}

internal sealed class NamePairComparer : IComparer<NamePair>, IEqualityComparer<NamePair>
{
    public static readonly NamePairComparer Instance = new();

    // Code point order, which is Go's byte order for valid UTF-8.
    public int Compare(NamePair a, NamePair b)
    {
        int n = Math.Min(a.Length, b.Length);
        for (int i = 0; i < n; i++)
        {
            char x = a[i], y = b[i];
            if (x != y)
            {
                return Fix(x) - Fix(y);
            }
        }
        return a.Length - b.Length;
    }

    private static int Fix(char c) => c >= 0xD800 ? (c >= 0xE000 ? c - 0x800 : c + 0x2000) : c;

    // Compares characters across both parts without concatenating.
    public bool Equals(NamePair a, NamePair b)
    {
        if (a.Length != b.Length)
        {
            return false;
        }
        for (int i = 0; i < a.Length; i++)
        {
            if (a[i] != b[i])
            {
                return false;
            }
        }
        return true;
    }

    public int GetHashCode(NamePair p)
    {
        uint h = 2166136261;
        for (int i = 0; i < p.Length; i++)
        {
            h = (h ^ p[i]) * 16777619;
        }
        return (int)h;
    }
}
