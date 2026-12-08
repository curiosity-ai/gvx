// Replays tests/golden/prometheus (pkg/prometheus). See
// oracle/golden_prometheus.go and oracle/prometheus_golden_test.go for the
// formats. The verifier scenarios ran in a synctest bubble whose clock
// starts at 2000-01-01 00:00:00 UTC.

using System.Buffers;
using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Metric.Proto;
using Gvx.Prometheus;
using PMetric = Gvx.Prometheus.Metric;
using Prom = Gvx.Prometheus.Prometheus;

namespace Gvx.Tests;

public sealed class PrometheusGoldenTests
{
    private const string Dir = "prometheus";

    private static string Hex(string s) => Convert.ToHexStringLower(Encoding.UTF8.GetBytes(s));

    private static string Str(string hexOrDash) => hexOrDash == "-" ? "" : Encoding.UTF8.GetString(Convert.FromHexString(hexOrDash));

    private static long L(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    internal static Dictionary<string, string>? ParseMap(string s)
    {
        if (s == "nil")
        {
            return null;
        }
        var m = new Dictionary<string, string>(StringComparer.Ordinal);
        if (s == "{}")
        {
            return m;
        }
        foreach (string kv in s.Split(','))
        {
            int eq = kv.IndexOf('=', StringComparison.Ordinal);
            m[Encoding.UTF8.GetString(Convert.FromHexString(kv[..eq]))] = Encoding.UTF8.GetString(Convert.FromHexString(kv[(eq + 1)..]));
        }
        return m;
    }

    internal static Number ParseNum(string s)
    {
        int c = s.IndexOf(':', StringComparison.Ordinal);
        return new Number { Int = L(s[..c]), Float = BitConverter.UInt64BitsToDouble(ulong.Parse(s[(c + 1)..], NumberStyles.HexNumber, CultureInfo.InvariantCulture)) };
    }

    private static string NumText(Number n) =>
        $"{n.Int}:{BitConverter.DoubleToUInt64Bits(n.Float).ToString("x", CultureInfo.InvariantCulture)}";

    /// <summary>Parses promData: labels, external labels, then the value.</summary>
    internal static Data ParseData(PMetric metric, string[] p, int i)
    {
        var d = new Data { Metric = metric, Labels = ParseMap(p[i]), ExternalLabels = ParseMap(p[i + 1]) };
        i += 2;
        if (p[i] == "E")
        {
            return d;
        }
        if (p[i] == "N" || p[i] == "B")
        {
            d.Number = ParseNum(p[i + 1]);
            i += 2;
        }
        if (i < p.Length && p[i] == "H")
        {
            var h = new Histogram { Total = ParseNum(p[i + 1]), Min = ParseNum(p[i + 2]), Max = ParseNum(p[i + 3]), SumOfSquaredDeviations = ParseNum(p[i + 4]) };
            h.Buckets = p[i + 5] == "-" ? [] : p[i + 5].Split(',').Select(b =>
            {
                int sl = b.IndexOf('/', StringComparison.Ordinal);
                return new Bucket(ParseNum(b[..sl]), ulong.Parse(b[(sl + 1)..], CultureInfo.InvariantCulture));
            }).ToArray();
            d.HistogramValue = h;
        }
        return d;
    }

    internal static PMetric ParseMetric(string[] p, int i) =>
        new() { Name = Str(p[i]), Type = (MetricType)L(p[i + 1]), Help = Str(p[i + 2]) };

    [Fact]
    public void WriteCases()
    {
        string[] lines = Golden.Lines(Dir, "write.txt");
        var reusable = new ReusableWriter();
        int cases = 0;
        string name = "";
        ExportOptions opts = default;
        var metrics = new List<PMetric>();
        var snaps = new List<(Snapshot S, SnapshotExportOptions O)>();
        long wantN = 0;
        string wantOut = "";
        foreach (string line in lines)
        {
            string[] p = line.Split(' ');
            switch (p[0])
            {
                case "case":
                    name = p[1];
                    opts = default;
                    metrics.Clear();
                    snaps.Clear();
                    break;
                case "header":
                    opts.CommentHeader = Str(p[1]);
                    break;
                case "written":
                    opts.MetricsWritten = p[1] switch
                    {
                        "nil" => null,
                        "{}" => [],
                        _ => p[1].Split(',').ToDictionary(Str, _ => true),
                    };
                    break;
                case "metric":
                    metrics.Add(ParseMetric(p, 2));
                    break;
                case "snap":
                    var s = new Snapshot { When = new Timestamp(L(p[2]), (int)L(p[3]), (int)L(p[4]), Str(p[5])) };
                    snaps.Add((s, new SnapshotExportOptions { ExporterPrefix = Str(p[6]), ExtraLabels = ParseMap(p[7]) }));
                    break;
                case "data":
                    snaps[(int)L(p[1])].S.Data.Add(ParseData(metrics[(int)L(p[2])], p, 3));
                    break;
                case "out":
                    wantN = L(p[1]);
                    wantOut = p.Length > 2 ? p[2] : "";
                    break;
                case "after":
                    var map = new Dictionary<Snapshot, SnapshotExportOptions>();
                    foreach (var (sn, so) in snaps)
                    {
                        map[sn] = so;
                    }
                    var ms = new MemoryStream();
                    GoError? err = cases % 2 == 0
                        ? reusable.Write(ms, opts, map, out long n)
                        : Prom.Write(ms, opts, map, out n);
                    Assert.Null(err);
                    Assert.True(wantOut == Convert.ToHexStringLower(ms.ToArray()), $"case {name}: output differs\nwant {Encoding.UTF8.GetString(Convert.FromHexString(wantOut))}\ngot  {Encoding.UTF8.GetString(ms.ToArray())}");
                    Assert.Equal(wantN, n);
                    var after = (opts.MetricsWritten?.Keys.ToList() ?? []).Select(Hex).Order(StringComparer.Ordinal).ToList();
                    Assert.Equal(p[1], after.Count == 0 ? "-" : string.Join(",", after));
                    cases++;
                    break;
            }
        }
        Assert.True(cases > 400);
    }

    private sealed class Bytes : IBufferWriter<byte>
    {
        public readonly ArrayBufferWriter<byte> W = new();

        public void Advance(int count) => W.Advance(count);

        public Memory<byte> GetMemory(int sizeHint = 0) => W.GetMemory(sizeHint);

        public Span<byte> GetSpan(int sizeHint = 0) => W.GetSpan(sizeHint);
    }

    [Fact]
    public void Numbers()
    {
        foreach (string line in Golden.Lines(Dir, "numbers.txt"))
        {
            string[] p = line.Split(' ');
            switch (p[0])
            {
                case "num":
                {
                    Number n = ParseNum(p[1]);
                    string got = $"num {p[1]} {Hex(n.ToString())} {B(n.IsInteger())} {BitConverter.DoubleToUInt64Bits(n.ToFloat()):x}";
                    Assert.Equal(line, got);
                    break;
                }
                case "cmp":
                {
                    Number a = ParseNum(p[1]), b = ParseNum(p[2]);
                    string gt;
                    try
                    {
                        gt = B(a.GreaterThan(b));
                    }
                    catch (InvalidOperationException e)
                    {
                        gt = "panic:" + Hex(e.Message);
                    }
                    Assert.Equal(line, $"cmp {p[1]} {p[2]} {B(a.SameType(b))} {gt}");
                    break;
                }
                case "newint":
                    Assert.Equal(p[2], NumText(Number.NewInt(L(p[1]))));
                    break;
                case "newfloat":
                    Assert.Equal(p[2], NumText(Number.NewFloat(BitConverter.UInt64BitsToDouble(ulong.Parse(p[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture)))));
                    break;
                case "int":
                {
                    var w = new Bytes();
                    if (p[3].StartsWith("panic:", StringComparison.Ordinal))
                    {
                        // Go panics dividing by zero after writing "-"; the
                        // port throws before writing anything.
                        Assert.Throws<DivideByZeroException>(() => Prom.WriteInteger(w, L(p[1])));
                        Assert.Equal("runtime error: integer divide by zero", Str(p[3]["panic:".Length..]));
                        break;
                    }
                    int n = Prom.WriteInteger(w, L(p[1]));
                    Assert.Equal(line, $"int {p[1]} {Convert.ToHexStringLower(w.W.WrittenSpan)} {n}");
                    break;
                }
                case "hex":
                {
                    var w = new Bytes();
                    if (p[3].StartsWith("panic:", StringComparison.Ordinal))
                    {
                        // Go's digit loop shifts its divisor to zero for values of 2^60 and up.
                        Assert.Throws<DivideByZeroException>(() => Prom.WriteHex(w, ulong.Parse(p[1], CultureInfo.InvariantCulture)));
                        Assert.Equal("", p[2]);
                        break;
                    }
                    int n = Prom.WriteHex(w, ulong.Parse(p[1], CultureInfo.InvariantCulture));
                    Assert.Equal(line, $"hex {p[1]} {Convert.ToHexStringLower(w.W.WrittenSpan)} {n}");
                    break;
                }
            }
        }
    }

    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void OrderedLabels()
    {
        string[] lines = Golden.Lines(Dir, "labels.txt");
        for (int i = 0; i < lines.Length; i += 3)
        {
            string spec = lines[i]["labels ".Length..];
            Dictionary<string, string>?[] maps = spec == "-" ? [] : spec.Split(';').Select(ParseMap).ToArray();
            var outs = new List<string>();
            string res = "ok";
            foreach (LabelOrError l in Prom.OrderedLabels(maps))
            {
                if (l.Error is not null)
                {
                    res = Hex(l.Error.Message);
                    continue;
                }
                outs.Add(Hex(l.Key) + "=" + Hex(l.Value));
            }
            Assert.Equal(lines[i + 1], "out " + (outs.Count == 0 ? "-" : string.Join(",", outs)));
            Assert.Equal(lines[i + 2], "err " + res);
        }
    }

    [Fact]
    public void VerifyScenarios()
    {
        string[] lines = Golden.Lines(Dir, "verify.txt");
        // synctest's clock: 2000-01-01 00:00:00 UTC, advanced only by sleeps.
        Timestamp now = new(946684800, 0);
        Verifier? v = null;
        int i = 0;
        int verified = 0;
        while (i < lines.Length)
        {
            string[] p = lines[i].Split(' ');
            switch (p[0])
            {
                case "scenario":
                case "end":
                    i++;
                    break;
                case "reg":
                {
                    var reg = MetricRegistration.Parser.ParseFrom(Convert.FromHexString(p.Length > 1 ? p[1] : ""));
                    GoError? err = Verifier.Create(reg, out v);
                    Assert.Equal(lines[i + 1], "new " + (err is null ? "ok" : Hex(err.Message)));
                    if (v is not null)
                    {
                        v.Now = () => now;
                    }
                    i += 2;
                    break;
                }
                case "sleep":
                    now = now.AddNanoseconds(L(p[1]));
                    i++;
                    break;
                case "snap":
                {
                    var snap = new Snapshot { When = now.AddNanoseconds(L(p[1])) };
                    int count = (int)L(p[2]);
                    for (int k = 0; k < count; k++)
                    {
                        string[] d = lines[i + 1 + k].Split(' ');
                        snap.Data.Add(ParseData(ParseMetric(d, 1), d, 4));
                    }
                    i += 1 + count;
                    string got;
                    try
                    {
                        GoError? err = v!.Verify(snap);
                        got = err is null ? "ok" : Hex(err.Message);
                    }
                    catch (InvalidOperationException e)
                    {
                        got = "panic:" + Hex(e.Message);
                    }
                    Assert.True(lines[i] == "verify " + got, $"line {i + 1}: want {lines[i]}, got {got}");
                    i++;
                    verified++;
                    break;
                }
                default:
                    throw new InvalidOperationException(lines[i]);
            }
        }
        Assert.True(verified > 500);
    }

    [Fact]
    public void TimestampText()
    {
        Assert.Equal("1999-12-31 23:59:58.7 +0000 UTC", new Timestamp(946684798, 700000000).ToString());
        Assert.Equal("2023-11-14 14:43:20 -0730 -0730", new Timestamp(1700000000, 0, -27000, "").ToString());
        Assert.Equal("0001-01-01 00:00:00 +0000 UTC", Timestamp.GoZero.ToString());
        Assert.Equal(-1L, new Timestamp(-1, 999999999).UnixMilli());
    }

    private static Dictionary<Snapshot, SnapshotExportOptions> BenchSnapshot(out ReusableWriter w)
    {
        w = new ReusableWriter();
        var counter = new PMetric { Name = "requests_total", Type = MetricType.Counter, Help = "Total requests." };
        var hist = new PMetric { Name = "latency", Type = MetricType.Histogram, Help = "Latency." };
        var s = new Snapshot { When = new Timestamp(1700000000, 123456789) };
        for (int i = 0; i < 20; i++)
        {
            s.Add(Data.LabeledIntData(counter, new Dictionary<string, string> { ["code"] = (200 + i).ToString(CultureInfo.InvariantCulture), ["method"] = "GET" }, i * 1000));
        }
        s.Add(new Data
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

    [Fact]
    public void ReusableWriteDoesNotAllocate()
    {
        var map = BenchSnapshot(out ReusableWriter w);
        var ms = new MemoryStream(1 << 16);
        var written = new Dictionary<string, bool>();
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 20; i++)
            {
                ms.Position = 0;
                written.Clear();
                w.Write(ms, new ExportOptions { MetricsWritten = written }, map, out _);
            }
        });
        Assert.Equal(0, bytes);
    }
}
