// Differential tests of the custom metrics that
// pkg/sentry/socket/netstack/netstack.go registers for netstack.Metrics,
// against oracle/netstackmetricgolden.

using System.Globalization;
using System.Reflection;
using Google.Protobuf.Reflection;
using Gvx.Metric;
using Gvx.Metric.Proto;
using Gvx.Sentry.Socket.Netstack;
using Gvx.Tcpip;
using Xunit;
using TcpipStats = Gvx.Tcpip.Stats;

namespace Gvx.Tests;

public class NetstackMetricGoldenTests
{
    private static string EnumName<T>(T v)
        where T : struct, Enum =>
        typeof(T).GetField(v.ToString())!.GetCustomAttribute<OriginalNameAttribute>()!.Name;

    private static string[] Lines(string kind) =>
        [.. Golden.Lines("netstackmetric", "registration.txt").Where(l => l.StartsWith(kind + "\t", StringComparison.Ordinal))];

    // The registered metadata of every /netstack/ metric.
    [Fact]
    public void RegistrationMatchesGo()
    {
        var set = new MetricSet(new MetricGoldenTests.Capture());
        NetstackMetrics.RegisterSocketMetrics(set);
        NetstackMetrics.RegisterStats(set, NetstackMetrics.NewMetrics());
        Assert.Null(set.Initialize());
        Assert.Null(set.GetMetricRegistration(out MetricRegistration? reg));
        string[] got = [.. reg!.Metrics
            .Where(md => md.Name.StartsWith("/netstack/", StringComparison.Ordinal))
            .OrderBy(md => md.Name, StringComparer.Ordinal)
            .Select(md => string.Join('\t', "metric", md.Name, md.PrometheusName, md.Cumulative ? "true" : "false", md.Sync ? "true" : "false",
                EnumName(md.Type), EnumName(md.Units), md.Description, md.Fields.Count.ToString(CultureInfo.InvariantCulture)))];
        Assert.Equal(Lines("metric"), got);
    }

    // Each stats field feeds the metric Go binds it to.
    [Fact]
    public void CountersFeedTheirMetrics()
    {
        var set = new MetricSet(new MetricGoldenTests.Capture());
        TcpipStats stats = NetstackMetrics.NewMetrics();
        object boxed = stats;
        var want = new Dictionary<string, long>();
        foreach (string line in Lines("counter"))
        {
            string[] f = line.Split('\t');
            long value = long.Parse(f[3], CultureInfo.InvariantCulture);
            Counter(boxed, f[1]).IncrementBy((ulong)value);
            want[f[2]] = value;
        }
        NetstackMetrics.RegisterStats(set, (TcpipStats)boxed);
        Assert.Null(set.Initialize());
        Assert.Null(set.GetMetricRegistration(out MetricRegistration? reg));
        var byProm = reg!.Metrics.ToDictionary(md => md.PrometheusName, md => md.Name);
        Assert.Null(set.GetSnapshot(new SnapshotOptions(), out MetricSnapshot? snap));
        var got = new Dictionary<string, long>();
        foreach (SnapshotData d in snap!.Data)
        {
            if (byProm.TryGetValue(d.Metric.Name, out string? name) && name.StartsWith("/netstack/", StringComparison.Ordinal) && d.Labels is null or { Count: 0 })
            {
                got[name] = d.IntValue!.Value;
            }
        }
        Assert.Equal(want.OrderBy(kv => kv.Key, StringComparer.Ordinal), got.OrderBy(kv => kv.Key, StringComparer.Ordinal));
    }

    // The counters of the table exist before FillIn, so FillIn keeps them.
    [Fact]
    public void MetricsKeepsTableCounters()
    {
        object boxed = NetstackMetrics.Metrics;
        foreach (string line in Lines("counter"))
        {
            Assert.NotNull(Counter(boxed, line.Split('\t')[1]));
        }
        Assert.NotNull(NetstackMetrics.Metrics.TCP.ActiveConnectionOpenings);
    }

    // Follows a Go field path through the boxed stats structs.
    private static StatCounter Counter(object stats, string path)
    {
        string[] parts = path.Split('.');
        object cur = stats;
        for (int i = 0; i < parts.Length - 1; i++)
        {
            cur = cur.GetType().GetField(parts[i])!.GetValue(cur)!;
        }
        return (StatCounter)cur.GetType().GetField(parts[^1])!.GetValue(cur)!;
    }
}
