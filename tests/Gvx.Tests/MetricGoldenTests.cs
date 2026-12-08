using System.Globalization;
using System.Text;
using Google.Protobuf;
using Gvx.Errors;
using Gvx.Metric;
using Gvx.Metric.Proto;
using Gvx.Proto;
using M = Gvx.Metric.Metric;

namespace Gvx.Tests;

/// <summary>Differential tests for pkg/metric (oracle/golden_metric.go, oracle/metric_golden_test.go).</summary>
public class MetricGoldenTests
{
    private static string Hex(string s) => Convert.ToHexStringLower(Encoding.UTF8.GetBytes(s));

    private static string Unhex(string h) => Encoding.UTF8.GetString(Convert.FromHexString(h));

    private static string Result(Func<GoError?> f)
    {
        try
        {
            return f() is { } e ? "err " + e.Message : "ok";
        }
        catch (InvalidOperationException e)
        {
            return "panic " + e.Message;
        }
    }

    [Fact]
    public void BucketersMatchGo()
    {
        ExponentialBucketer? b = null;
        int n = 0;
        foreach (var line in Golden.Lines("metric", "bucketers.txt"))
        {
            var f = line.Split(' ', 6);
            switch (f[0])
            {
                case "b":
                    double scale = BitConverter.UInt64BitsToDouble(ulong.Parse(f[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                    double growth = BitConverter.UInt64BitsToDouble(ulong.Parse(f[4], NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                    b = null;
                    string got;
                    try
                    {
                        b = M.NewExponentialBucketer(long.Parse(f[1], CultureInfo.InvariantCulture), ulong.Parse(f[2], CultureInfo.InvariantCulture), scale, growth);
                        got = Bounds(b);
                    }
                    catch (InvalidOperationException e)
                    {
                        got = "panic " + e.Message;
                    }
                    Assert.Equal(f[5], got);
                    n++;
                    break;
                case "i":
                    Assert.Equal(long.Parse(f[2], CultureInfo.InvariantCulture), b!.BucketIndex(long.Parse(f[1], CultureInfo.InvariantCulture)));
                    break;
                case "m":
                {
                    static double D(string h) => BitConverter.UInt64BitsToDouble(ulong.Parse(h, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                    double x = D(f[2]);
                    double got2 = f[1] switch
                    {
                        "log" => GoMath.Log(x),
                        "exp" => GoMath.Exp(x),
                        _ => GoMath.Pow(x, D(f[3])),
                    };
                    Assert.Equal(f[^1], BitConverter.DoubleToUInt64Bits(got2).ToString("x", CultureInfo.InvariantCulture));
                    break;
                }
                case "d":
                    var rest = line.Split(' ', 5);
                    string dgot;
                    try
                    {
                        dgot = Bounds(M.NewDurationBucketer(long.Parse(rest[1], CultureInfo.InvariantCulture), long.Parse(rest[2], CultureInfo.InvariantCulture), long.Parse(rest[3], CultureInfo.InvariantCulture)));
                    }
                    catch (InvalidOperationException e)
                    {
                        dgot = "panic " + e.Message;
                    }
                    Assert.Equal(rest[4], dgot);
                    break;
            }
        }
        Assert.True(n > 50);
    }

    private static string Bounds(IBucketer b) =>
        string.Join(',', Enumerable.Range(0, (int)b.NumFiniteBuckets() + 1).Select(i => b.LowerBound(i).ToString(CultureInfo.InvariantCulture)));

    /// <summary>Captures emitted events.</summary>
    internal sealed class Capture : Gvx.Eventchannel.IEmitter
    {
        public readonly List<IMessage> Msgs = [];

        public GoError? Emit(IMessage msg, out bool hangup)
        {
            hangup = false;
            lock (Msgs)
            {
                Msgs.Add(msg.Descriptor.Parser.ParseFrom(msg.ToByteArray()));
            }
            return null;
        }

        public GoError? Close() => null;

        public List<IMessage> Take()
        {
            lock (Msgs)
            {
                var m = Msgs.ToList();
                Msgs.Clear();
                return m;
            }
        }
    }

    /// <summary>Captures log lines as "level message".</summary>
    private sealed class LogCapture : ILogger
    {
        public readonly List<string> Lines = [];

        public bool IsLogging(LogLevel level) => true;

        public bool ShouldEmit(LogLevel level) => true;

        public void Emit(LogLevel level, string message, string? file, int line) => Lines.Add($"{(int)level} {message}");
    }

    /// <summary>The oracle's fixture, built in a fresh set.</summary>
    internal sealed class Fixture
    {
        public readonly FieldValue[] FA = [new("a0"), new("a1"), new("a2")];
        public readonly FieldValue[] FB = [new("b0"), new("b1")];
        public readonly FieldValue[] Big = [.. Enumerable.Range(0, 60).Select(i => new FieldValue($"v{i:D2}"))];
        public ulong CustomBase;
        public readonly Uint64Metric Counter, Gauge, Fields, BigM;
        public readonly DistributionMetric Dist, DistFields;
        public readonly TimerMetric Timer;

        public Fixture(MetricSet set)
        {
            var fa = Field.New("fa", FA);
            var fb = Field.New("fb", FB);
            var big = Field.New("big", Big);
            Counter = M.MustCreateNewUint64Metric(set, "/oracle/counter", new Uint64Metadata { Cumulative = true, Sync = true, Description = "A counter." });
            Gauge = M.MustCreateNewUint64Metric(set, "/oracle/gauge", new Uint64Metadata
            {
                Unit = MetricMetadata.Types.Units.Nanoseconds,
                Description = "A gauge with \"quotes\" <and> 'odd' chars\té.",
            });
            Fields = M.MustCreateNewUint64Metric(set, "/oracle/fields", new Uint64Metadata { Cumulative = true, Description = "Two fields.", Fields = [fa, fb] });
            BigM = M.MustCreateNewUint64Metric(set, "/oracle/big", new Uint64Metadata { Unit = (MetricMetadata.Types.Units)7, Description = "Many values.", Fields = [big] });
            Assert.Null(set.RegisterCustomUint64Metric("/oracle/custom", new Uint64Metadata { Cumulative = true, Description = "Custom.", Fields = [fa] },
                fv => CustomBase * (ulong)Array.IndexOf(FA, fv[0])));
            Assert.Null(set.RegisterCustomUint64Metric("/oracle/custom_scalar", new Uint64Metadata { Description = "Custom scalar." }, _ => CustomBase * 3));
            Assert.Null(set.NewDistributionMetric("/oracle/dist", true, M.NewExponentialBucketer(10, 5, 2.0, 1.5), MetricMetadata.Types.Units.Nanoseconds, "Distribution.", [], out Dist!));
            Assert.Null(set.NewDistributionMetric("/oracle/dist_fields", false, M.NewDurationBucketer(8, 1_000_000, 1_000_000_000), MetricMetadata.Types.Units.None,
                "Distribution with fields.", [fb, fa], out DistFields!));
            Assert.Null(set.NewTimerMetric("/oracle/timer", M.NewExponentialBucketer(5, 100, 0, 2), "Timer.", [fa], out Timer!));
        }
    }

    private static string Num(SnapshotNumber n) =>
        n.Float != 0 ? "f" + BitConverter.DoubleToUInt64Bits(n.Float).ToString("x", CultureInfo.InvariantCulture) : "i" + n.Int.ToString(CultureInfo.InvariantCulture);

    /// <summary>Same format as metricSnapLine in the oracle.</summary>
    private static string SnapLine(SnapshotData d)
    {
        string labels = d.Labels is null ? "nil" : "{" + string.Join(',', d.Labels.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => kv.Key + "=" + kv.Value)) + "}";
        // Go's prometheus.Type: TypeUntyped = 0, TypeGauge, TypeCounter, TypeHistogram.
        int type = d.Metric.Type switch
        {
            SnapshotMetricType.Gauge => 1,
            SnapshotMetricType.Counter => 2,
            _ => 3,
        };
        string head = $"{d.Metric.Name} {type} {Hex(d.Metric.Help)} {labels}";
        if (d.Histogram is { } h)
        {
            string bs = string.Join(',', h.Buckets.Select(b => $"{b.Samples}:{Num(b.UpperBound)}"));
            return $"{head} hist {Num(new SnapshotNumber(h.Total, 0))} {Num(new SnapshotNumber(0, h.SumOfSquaredDeviations))} {Num(new SnapshotNumber(h.Min, 0))} {Num(new SnapshotNumber(h.Max, 0))} {bs}";
        }
        return $"{head} int {Num(new SnapshotNumber(d.IntValue!.Value, 0))}";
    }

    internal static (MetricSet Set, Fixture Fx, Capture Cap) ReplayTrace()
    {
        var cap = new Capture();
        var set = new MetricSet(cap);
        var log = new LogCapture();
        set.Logger = log;
        _ = new M.BuiltinMetrics(set);
        Fixture? fx = null;
        long baseNs = 0, now = 0;
        set.WallNow = () => now;
        Action? endExec = null;
        var wantUpdates = new List<string>();
        var wantLogs = new List<string>();
        var wantSnaps = new List<string>();
        FieldValue[] Many(int n) => [.. Enumerable.Range(0, n).Select(i => new FieldValue(i.ToString(CultureInfo.InvariantCulture)))];
        var lines = Golden.Lines("metric", "trace.txt");
        for (int li = 0; li < lines.Length; li++)
        {
            var f = lines[li].Split(' ');
            string rest = f.Length > 1 ? lines[li][(f[0].Length + 1)..] : "";
            switch (f[0])
            {
                case "name":
                    string name = Unhex(f[1]);
                    Assert.Equal(rest[(f[1].Length + 1)..], Result(() => set.NewUint64Metric(name, new Uint64Metadata(), out _)));
                    break;
                case "nofield":
                    Assert.Equal(rest, Result(() => set.NewUint64Metric("/oracle/err_nofield", new Uint64Metadata { Fields = [Field.New("f")] }, out _)));
                    break;
                case "toomany":
                    Assert.Equal(rest, Result(() => set.NewUint64Metric("/oracle/err_toomany", new Uint64Metadata
                    {
                        Fields = [Field.New("x", Many(2000)), Field.New("y", Many(2000)), Field.New("z", Many(2000))],
                    }, out _)));
                    break;
                case "toomanydist":
                    Assert.Equal(rest, Result(() => set.NewDistributionMetric("/oracle/err_toomanydist", false, M.NewExponentialBucketer(3, 1, 0, 2),
                        MetricMetadata.Types.Units.None, "", [Field.New("x", Many(70000)), Field.New("y", Many(70000))], out _)));
                    break;
                case "dupvalue":
                    Assert.Equal(rest, Result(() =>
                    {
                        Field.New("dup", new FieldValue("x"), new FieldValue("y"), new FieldValue("x"));
                        return null;
                    }));
                    break;
                case "dupdist":
                    Assert.Equal(rest, Result(() => set.NewDistributionMetric("/oracle/ok_name", false, M.NewExponentialBucketer(3, 1, 0, 2), MetricMetadata.Types.Units.None, "", [], out _)));
                    break;
                case "baddistname":
                    Assert.Equal(rest, Result(() => set.NewDistributionMetric("bad", false, M.NewExponentialBucketer(3, 1, 0, 2), MetricMetadata.Types.Units.None, "", [], out _)));
                    break;
                case "notinit":
                    Assert.Equal(rest, Result(() => set.GetMetricRegistration(out _)));
                    break;
                case "notinitsnap":
                    Assert.Equal(rest, Result(() => set.GetSnapshot(default, out _)));
                    break;
                case "stagebase":
                    fx = new Fixture(set);
                    baseNs = now = long.Parse(f[1], CultureInfo.InvariantCulture);
                    set.StartStage(InitStage.RestoreConfig);
                    break;
                case "stage" when f[1] == "start":
                    now = baseNs + long.Parse(f[3], CultureInfo.InvariantCulture);
                    endExec = set.StartStage(InitStage.ExecConfig);
                    break;
                case "stage" when f[1] == "end":
                    now = baseNs + long.Parse(f[3], CultureInfo.InvariantCulture);
                    endExec!();
                    endExec();
                    break;
                case "stage" when f[1] == "marks":
                    long marks = baseNs + long.Parse(f[2], CultureInfo.InvariantCulture);
                    now = marks - 3_007_000_000;
                    set.StartStage(InitStage.Restore);
                    now += 3_000_000_000;
                    set.StartStage(InitStage.CreateProcess);
                    now += 7_000_000;
                    set.StartStage(InitStage.TaskStart)();
                    break;
                case "init":
                    Assert.Equal(rest, Result(set.Initialize));
                    break;
                case "init2":
                    Assert.Equal(rest, Result(set.Initialize));
                    break;
                case "disable":
                    Assert.Equal(rest, Result(set.Disable));
                    break;
                case "lateregister":
                    Assert.Equal(rest, Result(() => set.NewUint64Metric("/oracle/late", new Uint64Metadata(), out _)));
                    break;
                case "latedist":
                    Assert.Equal(rest, Result(() => set.NewDistributionMetric("/oracle/late", false, M.NewExponentialBucketer(3, 1, 0, 2), MetricMetadata.Types.Units.None, "", [], out _)));
                    break;
                case "reg":
                {
                    var reg = cap.Msgs.OfType<MetricRegistration>().Single();
                    var md = reg.Metrics.Single(m => m.Name == f[1]);
                    Assert.Equal(f[2], Convert.ToHexStringLower(md.ToDeterministicByteArray()));
                    break;
                }
                case "regstages":
                {
                    var reg = (MetricRegistration)cap.Take().Single();
                    Assert.Equal(f[1], string.Join(',', reg.Stages));
                    var names = reg.Metrics.Select(m => m.Name).Where(n => n.StartsWith("/oracle/", StringComparison.Ordinal) || !n.Contains("/a/", StringComparison.Ordinal)).Order(StringComparer.Ordinal);
                    Assert.Equal(lines.Where(l => l.StartsWith("reg /", StringComparison.Ordinal)).Select(l => l.Split(' ')[1]), names);
                    break;
                }
                case "custombase":
                    fx!.CustomBase = ulong.Parse(f[1], CultureInfo.InvariantCulture);
                    break;
                case "op":
                    ApplyOp(fx!, f);
                    break;
                case "emit":
                    log.Lines.Clear();
                    set.EmitMetricUpdate();
                    // Gather the oracle's lines for this round.
                    wantUpdates.Clear();
                    wantLogs.Clear();
                    wantSnaps.Clear();
                    int j = li + 1;
                    for (; j < lines.Length; j++)
                    {
                        var g = lines[j].Split(' ', 2);
                        if (g[0] == "update")
                        {
                            wantUpdates.Add(g[1]);
                        }
                        else if (g[0] == "log")
                        {
                            wantLogs.Add(Unhex(g[1]));
                        }
                        else if (g[0] == "snap")
                        {
                            wantSnaps.Add(g[1]);
                        }
                        else
                        {
                            break;
                        }
                    }
                    li = j - 1;
                    var gotUpdates = cap.Take().Select(m =>
                    {
                        var u = (MetricUpdate)m;
                        var keep = u.Metrics.Where(v => v.Name.StartsWith("/oracle/", StringComparison.Ordinal))
                            .OrderBy(v => v.Name + "\0" + string.Join("\0", v.FieldValues), StringComparer.Ordinal).ToList();
                        u.Metrics.Clear();
                        u.Metrics.Add(keep);
                        return Convert.ToHexStringLower(u.ToDeterministicByteArray());
                    }).ToList();
                    Assert.Equal(wantUpdates, gotUpdates);
                    var gotLogs = log.Lines.Where(l => l.Contains("/oracle/", StringComparison.Ordinal) || l.Contains("Stage ", StringComparison.Ordinal) || l.Contains("Emitting", StringComparison.Ordinal))
                        .Order(StringComparer.Ordinal).ToList();
                    Assert.Equal(wantLogs, gotLogs);
                    var gotSnaps = new List<string>();
                    foreach (bool filter in new[] { false, true })
                    {
                        var opts = new SnapshotOptions(filter ? m => m.Type == SnapshotMetricType.Histogram : null);
                        Assert.Null(set.GetSnapshot(opts, out var snap));
                        gotSnaps.AddRange(snap!.Data.Where(d => d.Metric.Name.StartsWith("oracle_", StringComparison.Ordinal))
                            .Select(d => (filter ? "true " : "false ") + SnapLine(d)).Order(StringComparer.Ordinal));
                    }
                    Assert.Equal(wantSnaps, gotSnaps);
                    break;
                default:
                    throw new InvalidDataException(lines[li]);
            }
        }
        return (set, fx!, cap);
    }

    private static void ApplyOp(Fixture fx, string[] f)
    {
        long P(int i) => long.Parse(f[i], CultureInfo.InvariantCulture);
        switch (f[1], f[2])
        {
            case ("counter", "inc"):
                fx.Counter.Increment();
                break;
            case ("gauge", "set"):
                fx.Gauge.Set(ulong.Parse(f[3], CultureInfo.InvariantCulture));
                break;
            case ("fields", "dec"):
                fx.Fields.Decrement(fx.FA[P(3)], fx.FB[P(4)]);
                break;
            case ("fields", "incby"):
                fx.Fields.IncrementBy((ulong)P(3), fx.FA[P(4)], fx.FB[P(5)]);
                break;
            case ("big", "inc"):
                fx.BigM.Increment(fx.Big[P(3)]);
                break;
            case ("dist", "add"):
                fx.Dist.AddSample(P(3));
                break;
            case ("distf", "add"):
                fx.DistFields.AddSample(P(3), fx.FB[P(4)], fx.FA[P(5)]);
                break;
            case ("timer", "add"):
                fx.Timer.AddSample(P(3), fx.FA[P(4)]);
                break;
            default:
                throw new InvalidDataException(string.Join(' ', f));
        }
    }

    [Fact]
    public void TraceMatchesGo() => ReplayTrace();

    private static IEnumerable<string[]> Profile(string kind) =>
        Golden.Lines("metric", "profile.txt").Where(l => l.StartsWith(kind + " ", StringComparison.Ordinal)).Select(l => l.Split(' ', 3));

    [Fact]
    public void WriteIntegerAndHexMatchGo()
    {
        foreach (var f in Profile("int"))
        {
            var sb = new StringBuilder();
            string got;
            try
            {
                ProfilingMetrics.WriteInteger(sb, long.Parse(f[1], CultureInfo.InvariantCulture));
                got = sb.ToString();
            }
            catch (Exception e) when (e is IndexOutOfRangeException or DivideByZeroException)
            {
                got = "panic";
            }
            Assert.Equal(f.Length > 2 ? f[2] : "", got);
        }
        foreach (var f in Profile("hex"))
        {
            var sb = new StringBuilder();
            string got;
            try
            {
                ProfilingMetrics.WriteHex(sb, ulong.Parse(f[1], CultureInfo.InvariantCulture));
                got = sb.ToString();
            }
            catch (DivideByZeroException)
            {
                got = "panic";
            }
            Assert.Equal(f[2], got);
        }
    }

    [Fact]
    public void CollectionStatsMatchGo()
    {
        foreach (var group in Profile("statslog").GroupBy(f => f[1]))
        {
            Assert.Null(CollectionStats.Parse(Unhex(group.Key), out var stats));
            Assert.Equal(Unhex(group.Key), stats!.ToJson());
            var got = new List<string>();
            try
            {
                stats.Log(m => got.Add("I " + Hex(m)), m => got.Add("W " + Hex(m)));
            }
            catch (DivideByZeroException)
            {
                got.Add("panic runtime error: integer divide by zero");
            }
            Assert.Equal(group.Select(f => f[2]), got);
        }
        foreach (var f in Profile("stats"))
        {
            var err = CollectionStats.Parse(Unhex(f[1]), out var stats);
            Assert.Equal(f[2], err is null ? stats!.ToJson() : "err");
        }
    }

    /// <summary>Collects profiling output in memory.</summary>
    private sealed class Sink : IProfilingMetricsWriter
    {
        public readonly StringBuilder Out = new();
        public readonly ManualResetEventSlim Closed = new();

        public void Write(ReadOnlySpan<byte> s)
        {
            lock (Out)
            {
                Out.Append(Encoding.UTF8.GetString(s));
            }
        }

        public void WriteString(string s)
        {
            lock (Out)
            {
                Out.Append(s);
            }
        }

        public GoError? Truncate(long size) => null;

        public GoError? Close()
        {
            Closed.Set();
            return null;
        }
    }

    /// <summary>Splits profiling output into its logical lines, checking lossy checksums.</summary>
    private static List<string> ProfileLines(string text, bool lossy)
    {
        var lines = new List<string>();
        uint overall = 1;
        bool sawHash = false;
        foreach (var raw in text.Split('\n'))
        {
            if (!lossy)
            {
                lines.Add(raw);
                continue;
            }
            if (raw.Length == 0)
            {
                continue;
            }
            Assert.StartsWith(ProfilingMetrics.MetricsPrefix, raw, StringComparison.Ordinal);
            string body = raw[ProfilingMetrics.MetricsPrefix.Length..];
            if (body.StartsWith(ProfilingMetrics.MetricsHashIndicator, StringComparison.Ordinal))
            {
                var hsb = new StringBuilder("0x");
                ProfilingMetrics.WriteHex(hsb, overall);
                Assert.Equal(ProfilingMetrics.MetricsHashIndicator + hsb, body);
                sawHash = true;
                continue;
            }
            int tab = body.LastIndexOf('\t');
            string line = body[..tab];
            var sb = new StringBuilder("0x");
            ProfilingMetrics.WriteHex(sb, ProfilingMetrics.Adler32(1, Encoding.UTF8.GetBytes(line)));
            Assert.Equal(sb.ToString(), body[(tab + 1)..]);
            overall = ProfilingMetrics.Adler32(overall, Encoding.UTF8.GetBytes(body + "\n"));
            lines.Add(line);
        }
        Assert.Equal(lossy, sawHash);
        return lines;
    }

    /// <summary>The header lines with START_TIME masked, the data rows without the time column, and the stats line.</summary>
    private static (List<string> Headers, HashSet<string> Rows, string Stats) Parts(List<string> lines)
    {
        var headers = new List<string>();
        var rows = new HashSet<string>();
        string stats = "";
        foreach (var l in lines)
        {
            if (l.StartsWith(ProfilingMetrics.MetricsStartTimeIndicator, StringComparison.Ordinal))
            {
                headers.Add(ProfilingMetrics.MetricsStartTimeIndicator);
            }
            else if (l.StartsWith(ProfilingMetrics.MetricsMetaIndicator, StringComparison.Ordinal) || l.StartsWith(ProfilingMetrics.TimeColumn, StringComparison.Ordinal))
            {
                headers.Add(l);
            }
            else if (l.StartsWith(ProfilingMetrics.MetricsStatsIndicator, StringComparison.Ordinal))
            {
                stats = l;
            }
            else if (l.Length > 0)
            {
                rows.Add(l[(l.IndexOf('\t') + 1)..]);
            }
        }
        return (headers, rows, stats);
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        var set = new MetricSet(new Capture());
        var fx = new Fixture(set);
        var a = fx.FA[1];
        var b = fx.FB[0];
        var v = fx.Big[57];
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                fx.Counter.Increment();
                fx.Fields.IncrementBy(3, a, b);
                fx.BigM.Increment(v);
                fx.Dist.AddSample(i);
                fx.DistFields.AddSample(i * 1000, b, a);
                fx.Timer.Start().Finish(a);
            }
        });
        Assert.Equal(0, bytes);
        Assert.Equal(0UL, fx.Counter.Value() % 1000);
        Assert.Equal(3 * fx.Counter.Value(), fx.Fields.Value(a, b));
        Assert.Equal(fx.Counter.Value(), fx.BigM.Value(v));
    }

    [Fact]
    public void LookupRejectsForeignValuesAndWrongDepth()
    {
        var set = new MetricSet(new Capture());
        var fx = new Fixture(set);
        var e1 = Assert.Throws<InvalidOperationException>(() => fx.Fields.Increment(new FieldValue("a0"), fx.FB[0]));
        Assert.Equal("invalid field value or did not reuse the same FieldValue pointer as passed in NewField", e1.Message);
        Assert.Throws<InvalidOperationException>(() => fx.BigM.Increment(new FieldValue("v00")));
        var e2 = Assert.Throws<InvalidOperationException>(() => fx.Fields.Increment(fx.FA[0]));
        Assert.Equal("invalid field lookup depth", e2.Message);
    }

    [Fact]
    public void TimerRecordsElapsedTime()
    {
        var set = new MetricSet(new Capture());
        var fx = new Fixture(set);
        var op = fx.Timer.Start(fx.FA[2]);
        Thread.Sleep(2);
        op.Finish();
        Assert.Null(set.Initialize());
        Assert.Null(set.GetSnapshot(default, out var snap));
        var h = snap!.Data.Single(d => d.Metric.Name == "oracle_timer").Histogram!;
        Assert.True(h.Min >= 1_000_000);
        Assert.Equal(1UL, h.Buckets.Aggregate(0UL, (s, x) => s + x.Samples));
    }

    [Fact]
    public void StageEndsOnlyWhileCurrent()
    {
        var cap = new Capture();
        var set = new MetricSet(cap);
        long now = 1_000_000_000;
        set.WallNow = () => now;
        var end = set.StartStage(InitStage.Restore);
        now += 5;
        set.StartStage(InitStage.TaskStart);
        now += 5;
        end();
        Assert.Null(set.Initialize());
        cap.Take();
        set.EmitMetricUpdate();
        var u = (MetricUpdate)cap.Take().Single();
        var st = Assert.Single(u.StageTiming);
        Assert.Equal("restore", st.Stage);
        Assert.Equal(5, st.Ended.Nanos - st.Started.Nanos);
        set.EmitMetricUpdate();
        Assert.Empty(cap.Take());
    }

    [Fact]
    public void FakeMetricsRecordNothing()
    {
        var b = new FakeMetricBuilder();
        var m = b.MustCreateNewUint64Metric("/x", new Uint64Metadata());
        m.Increment();
        Assert.Equal(0UL, m.Value());
        b.MustCreateNewTimerMetric("/t", M.NewExponentialBucketer(3, 1, 0, 2), "").Start().Finish();
        var set = new MetricSet(new Capture());
        var builtins = new M.BuiltinMetrics(set);
        Assert.Equal(["/weirdness", "/suspicious_operations", "/sentry_entry_point"], set.Uint64Metrics.Keys);
        Assert.Empty(set.DefinedProfilingMetrics);
        builtins.SentryProfiling.MustCreateNewUint64Metric("/prof", new Uint64Metadata());
        Assert.Equal(["/prof"], set.DefinedProfilingMetrics);
    }

    /// <summary>Same as metricSkeleton in the oracle.</summary>
    private static List<string> Skeleton(string text, bool lossy)
    {
        var outl = new List<string>();
        foreach (var l in text.Split('\n'))
        {
            string body = lossy && l.StartsWith(ProfilingMetrics.MetricsPrefix, StringComparison.Ordinal) ? l[ProfilingMetrics.MetricsPrefix.Length..] : l;
            string s = l;
            if (body.StartsWith(ProfilingMetrics.MetricsStartTimeIndicator, StringComparison.Ordinal))
            {
                s = "START_TIME";
            }
            else if (body.StartsWith(ProfilingMetrics.MetricsStatsIndicator, StringComparison.Ordinal))
            {
                string js = body[ProfilingMetrics.MetricsStatsIndicator.Length..];
                if (lossy)
                {
                    js = js[..js.LastIndexOf('\t')];
                }
                using var doc = System.Text.Json.JsonDocument.Parse(js);
                s = "STATS " + string.Join(',', doc.RootElement.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
            }
            else if (body.StartsWith(ProfilingMetrics.MetricsHashIndicator, StringComparison.Ordinal))
            {
                s = "ADLER32";
            }
            else if (body.Length > 0 && char.IsAsciiDigit(body[0]))
            {
                string row = body[(body.IndexOf('\t') + 1)..];
                if (lossy)
                {
                    row = row[..row.LastIndexOf('\t')];
                }
                s = "ROW\t" + row;
            }
            if (outl.Count > 0 && s.StartsWith("ROW\t", StringComparison.Ordinal) && outl[^1] == s)
            {
                continue;
            }
            outl.Add(s);
        }
        return outl;
    }

    [Fact]
    public void ProfilingMatchesGo()
    {
        var (set, fx, _) = ReplayTrace();
        foreach (var f in Profile("err"))
        {
            var err = set.StartProfilingMetrics(new ProfilingMetricsOptions { Sink = new Sink(), Metrics = Unhex(f[1]), RateNs = 1_000_000 });
            Assert.Equal(f[2], err?.Message);
        }
        fx.Counter.IncrementBy(5);
        fx.Gauge.Set(1UL << 62);
        fx.Fields.Increment(fx.FA[2], fx.FB[1]);
        foreach (var group in Profile("out").GroupBy(f => f[1]))
        {
            bool lossy = group.Key == "true";
            var want = group.Select(f => Unhex(f[2])).ToList();
            var sink = new Sink();
            Assert.Null(set.StartProfilingMetrics(new ProfilingMetricsOptions
            {
                Sink = sink,
                Lossy = lossy,
                Metrics = "/oracle/counter, /oracle/fields,/oracle/gauge",
                RateNs = 1_000_000,
            }));
            Thread.Sleep(20);
            set.StopProfilingMetrics();
            Assert.True(sink.Closed.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
            string text = sink.Out.ToString();
            // Checksums and the STATS line of this run.
            var parts = Parts(ProfileLines(text, lossy));
            Assert.Null(CollectionStats.Parse(parts.Stats, out var stats));
            Assert.True(stats!.TotalSnapshots > 0);
            Assert.Equal(1_000_000UL, stats.CollectionRateNanos);
            Assert.Equal(want, Skeleton(text, lossy));
        }
    }
}
