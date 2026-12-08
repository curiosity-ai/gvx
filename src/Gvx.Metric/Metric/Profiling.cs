// Port of pkg/metric/profiling_metric.go and the WriteInteger and WriteHex
// helpers it uses from pkg/prometheus/prometheus.go.

using System.Globalization;
using System.Text;
using System.Threading.Channels;
using Gvx.Errors;
using Gvx.Proto;
using Duration = Gvx.Time.Duration;

namespace Gvx.Metric;

/// <summary>Destination of profiling metrics (Go: ProfilingMetricsWriter).</summary>
public interface IProfilingMetricsWriter
{
    void Write(ReadOnlySpan<byte> s);

    void WriteString(string s);

    GoError? Truncate(long size);

    GoError? Close();
}

/// <summary>Go: ProfilingMetricsOptions.</summary>
public sealed record ProfilingMetricsOptions
{
    /// <summary>The output sink.</summary>
    public required IProfilingMetricsWriter Sink { get; init; }

    /// <summary>Writes checksummed, prefixed lines that survive interleaving with other output.</summary>
    public bool Lossy { get; init; }

    /// <summary>Comma-separated uint64 metric names to collect.</summary>
    public string Metrics { get; init; } = "";

    /// <summary>Collection interval in nanoseconds.</summary>
    public long RateNs { get; init; }
}

/// <summary>Statistics of one profiling run (Go: CollectionStats).</summary>
public sealed class CollectionStats
{
    internal readonly Lock Mu = new();

    public ulong CollectionRateNanos;
    public ulong CheapStartNanos;
    public ulong CheapLastCollectionNanos;
    public ulong TotalSnapshots;
    public ulong TotalSleepTimingErrorNanos;
    public ulong TotalCollectionTimingErrorNanos;
    public ulong NumBackoffSleeps;
    public ulong TotalBackoffSleepNanos;

    private static readonly string[] s_names =
    [
        "collection_rate_nanos", "cheap_start_nanos", "cheap_last_collection_nanos", "total_snapshots",
        "total_sleep_timing_error_nanos", "total_collection_timing_error_nanos", "num_backoff_sleeps", "total_backoff_sleep_nanos",
    ];

    private ref ulong FieldRef(int i)
    {
        switch (i)
        {
            case 0: return ref CollectionRateNanos;
            case 1: return ref CheapStartNanos;
            case 2: return ref CheapLastCollectionNanos;
            case 3: return ref TotalSnapshots;
            case 4: return ref TotalSleepTimingErrorNanos;
            case 5: return ref TotalCollectionTimingErrorNanos;
            case 6: return ref NumBackoffSleeps;
            default: return ref TotalBackoffSleepNanos;
        }
    }

    /// <summary>The encoding/json form of the stats.</summary>
    public string ToJson()
    {
        lock (Mu)
        {
            var sb = new StringBuilder("{");
            for (int i = 0; i < s_names.Length; i++)
            {
                if (i > 0)
                {
                    sb.Append(',');
                }
                sb.Append('"').Append(s_names[i]).Append("\":").Append(FieldRef(i).ToString(CultureInfo.InvariantCulture));
            }
            return sb.Append('}').ToString();
        }
    }

    /// <summary>Go: CollectionStats.WriteTo.</summary>
    public long WriteTo(IProfilingMetricsWriter w)
    {
        byte[] b = Encoding.UTF8.GetBytes(ToJson());
        w.Write(b);
        return b.Length;
    }

    /// <summary>
    /// Go: ParseCollectionStats. Accepts encoding/json input: keys match
    /// case-insensitively, unknown keys are ignored. Error texts differ from Go.
    /// </summary>
    public static GoError? Parse(string line, out CollectionStats? stats)
    {
        stats = null;
        if (line.StartsWith(ProfilingMetrics.MetricsStatsIndicator, StringComparison.Ordinal))
        {
            line = line[ProfilingMetrics.MetricsStatsIndicator.Length..];
        }
        var s = new CollectionStats();
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(line);
            if (doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Null)
            {
                stats = s;
                return null;
            }
            foreach (var p in doc.RootElement.EnumerateObject())
            {
                int i = Array.FindIndex(s_names, n => string.Equals(n, p.Name, StringComparison.OrdinalIgnoreCase));
                if (i < 0)
                {
                    continue;
                }
                if (p.Value.ValueKind == System.Text.Json.JsonValueKind.Null)
                {
                    continue;
                }
                if (!p.Value.TryGetUInt64(out ulong v))
                {
                    return new GoError($"json: cannot unmarshal {p.Value.ValueKind} into Go struct field CollectionStats.{s_names[i]} of type uint64");
                }
                s.FieldRef(i) = v;
            }
        }
        catch (Exception e) when (e is System.Text.Json.JsonException or InvalidOperationException)
        {
            return new GoError(e.Message);
        }
        stats = s;
        return null;
    }

    /// <summary>
    /// Go: CollectionStats.Log. Passes finished messages instead of a format
    /// and arguments. Throws DivideByZeroException where Go panics.
    /// </summary>
    public void Log(Action<string> infoFn, Action<string> warningFn)
    {
        lock (Mu)
        {
            var captureDuration = (long)(CheapLastCollectionNanos - CheapStartNanos);
            var collectionRate = (long)CollectionRateNanos;
            var totalSleepTimingError = (long)TotalSleepTimingErrorNanos;
            var totalCollectionTimingError = (long)TotalCollectionTimingErrorNanos;
            var totalBackoffSleep = (long)TotalBackoffSleepNanos;

            ulong expectedSnapshots = (ulong)(captureDuration / collectionRate);
            if (TotalSnapshots == expectedSnapshots + 1)
            {
                expectedSnapshots = TotalSnapshots;
            }
            double captureRate = 0.0;
            if (expectedSnapshots > 0)
            {
                captureRate = (double)TotalSnapshots / expectedSnapshots;
            }
            if (captureRate < .99)
            {
                warningFn($"Captured {TotalSnapshots} snapshots out of {expectedSnapshots} expected ({F2(captureRate * 100.0)}% capture rate) over {D(captureDuration)}.");
                warningFn("This indicates that the profiling metrics writer is not keeping up with the metrics collection rate.");
                warningFn("Ensure that the profiling metrics log is stored on a fast storage device, or consider reducing the metric profiling rate.");
            }
            else
            {
                infoFn($"Captured {TotalSnapshots} snapshots out of {expectedSnapshots} expected ({F2(captureRate * 100.0)}% capture rate) over {D(captureDuration)}. This is acceptable.");
            }
            long averageSleepTimingError = totalSleepTimingError / (long)TotalSnapshots;
            double sleepTimingErrorVsRate = (double)averageSleepTimingError / collectionRate;
            if (sleepTimingErrorVsRate > .1)
            {
                warningFn($"Average sleep timing error is high: {D(averageSleepTimingError)} ({F2(sleepTimingErrorVsRate * 100.0)}% of the collection interval).");
                warningFn("This means the profiling metrics collector is not waking up at the correct time to collect the next snapshot.");
                warningFn("This may mean that the CPU is overloaded (e.g. from other processes running on the same machine or from the workload itself taking up all the cores).");
                warningFn("Consider using a slower profiling rate, removing other background processes, or tweaking the sleep consts in profiling_metric.go.");
            }
            else
            {
                infoFn($"Average sleep timing error: {D(averageSleepTimingError)} ({F2(sleepTimingErrorVsRate * 100.0)}% of the collection interval). This is acceptable.");
            }
            long averageCollectionTimingError = totalCollectionTimingError / (long)TotalSnapshots;
            double collectionTimingErrorVsRate = (double)averageCollectionTimingError / collectionRate;
            if (collectionTimingErrorVsRate > .1)
            {
                warningFn($"Average collection timing error is high: {D(averageCollectionTimingError)} ({F2(collectionTimingErrorVsRate * 100.0)}% of the collection interval).");
                warningFn("This means the time between getting the value of the first metric vs the last metric within a single collection cycle is a too large fraction of the profiling rate.");
                warningFn("This means there is significant drift between the time a value is reported as having vs the time it was actually scraped, relative to the profiling interval.");
                warningFn("Consider using a slower profiling rate or profiling fewer metrics at a time.");
            }
            else
            {
                infoFn($"Average collection timing error: {D(averageCollectionTimingError)} ({F2(collectionTimingErrorVsRate * 100.0)}% of the collection interval). This is acceptable.");
            }
            if (NumBackoffSleeps > 0)
            {
                double ratioLostToBackoff = (double)totalBackoffSleep / captureDuration;
                if (ratioLostToBackoff > .05)
                {
                    // Go passes no arguments here, so fmt prints MISSING markers.
                    warningFn("Backed off %!d(MISSING) times due to slow writer; total %!v(MISSING) spent in backoff sleep (%!f(MISSING)% of the capture duration).");
                    warningFn("This indicates that the profiling metrics writer is not keeping up with the metrics collection rate.");
                    warningFn("Ensure that the profiling metrics log is stored on a fast storage device, or consider reducing the metric profiling rate.");
                }
                else
                {
                    infoFn($"Backed off {NumBackoffSleeps} times due to slow writer; total {D(totalBackoffSleep)} spent in backoff sleep ({F2(ratioLostToBackoff * 100.0)}% of the capture duration). This is acceptable.");
                }
            }
        }
    }

    private static string D(long ns) => new Duration(ns).ToString();

    /// <summary>Go fmt %.2f.</summary>
    internal static string F2(double v) =>
        double.IsNaN(v) ? "NaN" : double.IsPositiveInfinity(v) ? "+Inf" : double.IsNegativeInfinity(v) ? "-Inf"
        : v.ToString("F2", CultureInfo.InvariantCulture);
}

/// <summary>Profiling metric collection (Go: StartProfilingMetrics and friends).</summary>
public static class ProfilingMetrics
{
    internal const int SnapshotBufferSize = 1024;
    internal const int SnapshotRingbufferSize = 128;
    public const string MetricsPrefix = "GVISOR_METRICS\t";
    public const string MetricsHashIndicator = "ADLER32\t";
    public const string TimeColumn = "Time (ns)";
    public const string MetricsMetaIndicator = "META\t";
    public const string MetricsStartTimeIndicator = "START_TIME\t";
    public const string MetricsStatsIndicator = "STATS\t";

    internal const int LineBufSize = 4 * 1024;
    internal const int BufSize = 984 * 1024;
    internal const int BufferedLines = BufSize / LineBufSize;

    /// <summary>Go: prometheus.WriteInteger.</summary>
    internal static void WriteInteger(StringBuilder w, long val)
    {
        if (val == 0)
        {
            w.Append('0');
            return;
        }
        if (val < 0)
        {
            w.Append('-');
            val = -val;
        }
        long dec = 1;
        for (; val / dec != 0; dec *= 10)
        {
        }
        for (dec /= 10; dec > 0; dec /= 10)
        {
            long digit = val / dec % 10;
            // long.MinValue stays negative, and Go then slices with a
            // negative index and panics.
            if (digit < 0)
            {
                throw new IndexOutOfRangeException();
            }
            w.Append((char)('0' + digit));
        }
    }

    /// <summary>Go: prometheus.WriteHex. Go divides by zero for values of 2^60 and above.</summary>
    internal static void WriteHex(StringBuilder w, ulong val)
    {
        const string hexDigits = "0123456789abcdef";
        if (val == 0)
        {
            w.Append('0');
            return;
        }
        ulong hex = 16;
        for (; val / hex != 0; hex <<= 4)
        {
        }
        for (hex >>= 4; hex > 0; hex >>= 4)
        {
            w.Append(hexDigits[(int)(val / hex % 16)]);
        }
    }

    /// <summary>Go: hash/adler32 over data, continuing from adler.</summary>
    internal static uint Adler32(uint adler, ReadOnlySpan<byte> data)
    {
        const uint mod = 65521;
        uint s1 = adler & 0xffff, s2 = adler >> 16;
        while (data.Length > 0)
        {
            int n = Math.Min(data.Length, 5552);
            foreach (byte b in data[..n])
            {
                s1 += b;
                s2 += s1;
            }
            s1 %= mod;
            s2 %= mod;
            data = data[n..];
        }
        return s2 << 16 | s1;
    }

    /// <summary>The header lines StartProfilingMetrics writes (Go: the headers slice).</summary>
    internal static GoError? BuildHeaders(MetricSet set, ProfilingMetricsOptions opts, long startUnixNs,
        out List<string> headers, out List<Func<ulong>> valueFuncs)
    {
        headers = [];
        valueFuncs = [];
        var columns = new StringBuilder(TimeColumn);
        if (opts.Metrics.Length == 0)
        {
            if (set.DefinedProfilingMetrics.Count > 0)
            {
                return new GoError($"a value for --profiling-metrics was not specified; consider using a subset of '--profiling-metrics={string.Join(',', set.DefinedProfilingMetrics)}'");
            }
            return new GoError("a value for --profiling-metrics was not specified; also no conditionally compiled metrics found, consider compiling runsc with --go_tag=condmetric_profiling");
        }
        foreach (var raw in opts.Metrics.Split(','))
        {
            string name = raw.Trim();
            if (!set.Uint64Metrics.TryGetValue(name, out var m))
            {
                return new GoError($"given profiling metric name '{name}' does not correspond to a registered Uint64 metric");
            }
            headers.Add(MetricsMetaIndicator + name + "\t" + ProtoJson.Marshal(m.Metadata));
            if (FieldMapper.Create(m.Fields, out var fm) is { } ferr)
            {
                return new GoError($"failed to create field mapper for metric {Field.GoQuote(name)}: {ferr.Message}", ferr);
            }
            var value = m.Value;
            for (long key = 0; key < fm.NumKeys; key++)
            {
                var fieldValues = new FieldValue[m.Fields.Length];
                fm.KeyToMultiFieldInPlace(key, fieldValues);
                columns.Append('\t').Append(name);
                if (fieldValues.Length > 0)
                {
                    columns.Append('[');
                    for (int i = 0; i < fieldValues.Length; i++)
                    {
                        if (i > 0)
                        {
                            columns.Append(',');
                        }
                        columns.Append(fieldValues[i].Value);
                    }
                    columns.Append(']');
                }
                valueFuncs.Add(() => value(fieldValues));
            }
        }
        if (opts.Lossy)
        {
            columns.Append("\tChecksum");
        }
        headers.Add(MetricsStartTimeIndicator + startUnixNs.ToString(CultureInfo.InvariantCulture));
        headers.Add(columns.ToString());
        return null;
    }
}

/// <summary>Per-set profiling state (Go: the profiling package globals).</summary>
internal sealed class ProfilingState
{
    public int Started;
    public int Stop;
    public Channel<CollectionStats>? Done;
}

/// <summary>Buffered output to a profiling sink (Go: bufferedMetricsWriter).</summary>
internal abstract class BufferedMetricsWriter(IProfilingMetricsWriter underlying)
{
    protected readonly IProfilingMetricsWriter Underlying = underlying;
    public readonly StringBuilder Line = new();

    public abstract void NewLine();

    public abstract void Flush();

    public GoError? Truncate(long size) => Underlying.Truncate(size);

    public abstract GoError? Close();
}

/// <summary>Go: bufferedWriter.</summary>
internal sealed class PlainBufferedWriter(IProfilingMetricsWriter underlying) : BufferedMetricsWriter(underlying)
{
    private readonly StringBuilder _buf = new(ProfilingMetrics.BufSize + ProfilingMetrics.LineBufSize);

    public override void NewLine()
    {
        _buf.Append(Line).Append('\n');
        Line.Clear();
        if (_buf.Length >= ProfilingMetrics.BufSize)
        {
            Flush();
        }
    }

    public override void Flush()
    {
        _buf.Append(Line);
        Line.Clear();
        Underlying.WriteString(_buf.ToString());
        _buf.Clear();
    }

    public override GoError? Close()
    {
        Flush();
        return Underlying.Close();
    }
}

/// <summary>Go: lossyBufferedWriter. Prefixes and checksums every line.</summary>
internal sealed class LossyBufferedWriter : BufferedMetricsWriter
{
    private readonly StringBuilder _flush = new();
    private uint _overall = 1;
    private int _lines;

    public LossyBufferedWriter(IProfilingMetricsWriter underlying) : base(underlying) => _flush.Append('\n');

    public override void Flush()
    {
        if (_lines > 0)
        {
            _flush.Append('\n');
            Underlying.WriteString(_flush.ToString());
            _flush.Clear();
            _flush.Append('\n');
            _lines = 0;
        }
    }

    public override void NewLine()
    {
        byte[] line = Encoding.UTF8.GetBytes(Line.ToString());
        Line.Clear();
        uint lineHash = ProfilingMetrics.Adler32(1, line);
        var entry = new StringBuilder();
        entry.Append(Encoding.UTF8.GetString(line)).Append("\t0x");
        ProfilingMetrics.WriteHex(entry, lineHash);
        entry.Append('\n');
        string e = entry.ToString();
        _flush.Append(ProfilingMetrics.MetricsPrefix).Append(e);
        _overall = ProfilingMetrics.Adler32(_overall, Encoding.UTF8.GetBytes(e));
        _lines++;
        if (_lines >= ProfilingMetrics.BufferedLines || _flush.Length >= ProfilingMetrics.BufSize)
        {
            Flush();
        }
    }

    public override GoError? Close()
    {
        Flush();
        _flush.Append(ProfilingMetrics.MetricsPrefix).Append(ProfilingMetrics.MetricsHashIndicator).Append("0x");
        ProfilingMetrics.WriteHex(_flush, _overall);
        _flush.Append('\n');
        Underlying.WriteString(_flush.ToString());
        _overall = 1;
        Line.Clear();
        _flush.Clear();
        return Underlying.Close();
    }
}

/// <summary>Collection and writer threads (Go: collectProfilingMetrics, writeProfilingMetrics).</summary>
internal static class ProfilingRun
{
    private readonly record struct WriteReq(int RingbufferIdx, int NumLines);

    private sealed class Snapshots(int numEntries)
    {
        public readonly int NumEntries = numEntries;
        public readonly ulong[][] Ring = CreateRing(numEntries);
        public int CurWriterIndex = ProfilingMetrics.SnapshotRingbufferSize - 1;

        private static ulong[][] CreateRing(int numEntries)
        {
            var r = new ulong[ProfilingMetrics.SnapshotRingbufferSize][];
            for (int i = 0; i < r.Length; i++)
            {
                r[i] = new ulong[ProfilingMetrics.SnapshotBufferSize * (numEntries + 1)];
            }
            return r;
        }
    }

    public static GoError? Start(MetricSet set, ProfilingMetricsOptions opts)
    {
        if (!set.Initialized)
        {
            return new GoError("metric initialization is not complete");
        }
        if (ProfilingMetrics.BuildHeaders(set, opts, set.WallNow(), out var headers, out var valueFuncs) is { } err)
        {
            return err;
        }
        var st = set.Profiling;
        if (Interlocked.CompareExchange(ref st.Started, 1, 0) != 0)
        {
            return new GoError("profiling metrics have already been started");
        }
        var s = new Snapshots(valueFuncs.Count);
        _ = opts.Sink.Truncate(0);
        Volatile.Write(ref st.Stop, 0);
        st.Done = Channel.CreateBounded<CollectionStats>(1);
        var writeCh = Channel.CreateBounded<WriteReq>(ProfilingMetrics.SnapshotRingbufferSize);
        long cheapStart = Metric.CheapNowNano();
        var stats = new CollectionStats
        {
            CollectionRateNanos = (ulong)opts.RateNs,
            CheapStartNanos = (ulong)cheapStart,
        };
        var funcs = valueFuncs.ToArray();
        BufferedMetricsWriter sink = opts.Lossy ? new LossyBufferedWriter(opts.Sink) : new PlainBufferedWriter(opts.Sink);
        new Thread(() => Collect(st, s, funcs, cheapStart, opts.RateNs, writeCh.Writer, stats, set.Logger)) { IsBackground = true, Name = "profiling-collect" }.Start();
        new Thread(() => Write(st, sink, s, headers, writeCh.Reader, stats)) { IsBackground = true, Name = "profiling-write" }.Start();
        set.Logger.Infof($"Profiling metrics started.");
        return null;
    }

    private static void Collect(ProfilingState st, Snapshots s, Func<ulong>[] valueFuncs, long cheapStart, long rateNs,
        ChannelWriter<WriteReq> writeCh, CollectionStats stats, ILogger logger)
    {
        lock (stats.Mu)
        {
            int numEntries = s.NumEntries + 1;
            int ringbufferIdx = 0;
            int curSnapshot = 0;
            long before = 0;
            const double initialBackoffFactor = 1.0, backoffFactorGrowth = 1.125, backoffFactorMax = 256.0;
            double backoffFactor = initialBackoffFactor;
            bool stopCollecting = false;
            for (long next = cheapStart; !stopCollecting; next += rateNs)
            {
                if (Volatile.Read(ref st.Stop) != 0)
                {
                    stopCollecting = true;
                    stats.CheapLastCollectionNanos = (ulong)next;
                }
                while (true)
                {
                    const long spinMaxNanos = 50_000, yieldMaxNanos = 2_500_000, wakeUpNanos = 100_000;
                    before = Metric.CheapNowNano();
                    long toNext = next - before;
                    if (toNext <= 0)
                    {
                        break;
                    }
                    if (toNext < spinMaxNanos)
                    {
                        continue;
                    }
                    if (toNext < yieldMaxNanos)
                    {
                        Thread.Yield();
                        continue;
                    }
                    Thread.Sleep(TimeSpan.FromTicks((toNext - wakeUpNanos) / 100));
                }
                var ring = s.Ring[ringbufferIdx];
                int b = curSnapshot * numEntries;
                for (int i = 1; i < numEntries; i++)
                {
                    ring[b + i] = valueFuncs[i - 1]();
                }
                long after = Metric.CheapNowNano();
                long middle = (before + after) / 2;
                ring[b] = (ulong)(middle - cheapStart);
                curSnapshot++;
                stats.TotalSnapshots++;
                stats.TotalSleepTimingErrorNanos += (ulong)Math.Max(next - before, before - next);
                stats.TotalCollectionTimingErrorNanos += (ulong)(after - before);
                if (curSnapshot == ProfilingMetrics.SnapshotBufferSize)
                {
                    Send(writeCh, new WriteReq(ringbufferIdx, curSnapshot));
                    curSnapshot = 0;
                    for (ringbufferIdx = (ringbufferIdx + 1) % ProfilingMetrics.SnapshotRingbufferSize;
                        ringbufferIdx == Volatile.Read(ref s.CurWriterIndex);)
                    {
                        long backoff = (long)(rateNs * (long)backoffFactor);
                        logger.Warningf($"Profiling metrics collector exhausted the entire ringbuffer... backing off for {new Duration(backoff)} to let writer catch up.");
                        stats.NumBackoffSleeps++;
                        stats.TotalBackoffSleepNanos += (ulong)backoff;
                        Thread.Sleep(TimeSpan.FromTicks(backoff / 100));
                        backoffFactor = Math.Min(backoffFactor * backoffFactorGrowth, backoffFactorMax);
                    }
                }
            }
            if (curSnapshot != 0)
            {
                Send(writeCh, new WriteReq(ringbufferIdx, curSnapshot));
            }
        }
        writeCh.Complete();
    }

    private static void Send<T>(ChannelWriter<T> w, T v)
    {
        while (!w.TryWrite(v))
        {
            w.WaitToWriteAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    private static void Write(ProfilingState st, BufferedMetricsWriter sink, Snapshots s, List<string> headers,
        ChannelReader<WriteReq> reqs, CollectionStats stats)
    {
        int numEntries = s.NumEntries + 1;
        foreach (var h in headers)
        {
            sink.Line.Append(h);
            sink.NewLine();
        }
        while (reqs.WaitToReadAsync().AsTask().GetAwaiter().GetResult())
        {
            while (reqs.TryRead(out var req))
            {
                Volatile.Write(ref s.CurWriterIndex, req.RingbufferIdx);
                var ring = s.Ring[req.RingbufferIdx];
                for (int i = 0; i < req.NumLines; i++)
                {
                    int b = i * numEntries;
                    ProfilingMetrics.WriteInteger(sink.Line, (long)ring[b]);
                    for (int j = 1; j < numEntries; j++)
                    {
                        sink.Line.Append('\t');
                        ProfilingMetrics.WriteInteger(sink.Line, (long)ring[b + j]);
                    }
                    sink.NewLine();
                }
            }
        }
        sink.Line.Append(ProfilingMetrics.MetricsStatsIndicator).Append(stats.ToJson());
        sink.NewLine();
        sink.Close();
        st.Done!.Writer.TryWrite(stats);
    }

    public static void Stop(MetricSet set)
    {
        var st = set.Profiling;
        if (Volatile.Read(ref st.Started) == 0)
        {
            return;
        }
        if (Interlocked.CompareExchange(ref st.Stop, 1, 0) != 0)
        {
            return;
        }
        var stats = st.Done!.Reader.ReadAsync().AsTask().GetAwaiter().GetResult();
        Volatile.Write(ref st.Started, 0);
        set.Logger.Infof($"Profiling metrics stopped.");
        var logger = set.Logger;
        stats.Log(m => logger.Infof($"Profiling metrics: {m}"), m => logger.Warningf($"Profiling metrics: {m}"));
    }
}
