using System.Reflection;
using System.Text.Json;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using Gvx.Metric;
using Gvx.Metric.Proto;
using Gvx.Proto;
using Gvx.Sentry;
using Gvx.Sentry.Checkpoint;
using Gvx.Sentry.Fscheckpoint;
using Fspb = Gvx.Sentry.Fscheckpoint.Proto;

namespace Gvx.Tests;

/// <summary>
/// Differential tests for pkg/sentry/fscheckpoint (oracle/golden_fscheckpoint.go),
/// pkg/sentry/fsmetric (oracle/fsmetricgolden), and pkg/coverage.
/// </summary>
public class FscheckpointGoldenTests
{
    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";

    [Fact]
    public void BundlesMatchGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines("fscheckpoint", "bundles.txt"))
        {
            JsonElement want = JsonDocument.Parse(line).RootElement;
            JsonElement v = want.GetProperty("vals");
            string[]? vals = v.ValueKind == JsonValueKind.Null ? null : [.. v.EnumerateArray().Select(x => x.GetString()!)];
            string label = vals is null ? "nil" : string.Join('|', vals);
            string err = "", json = "";
            bool hasPrefixes = false;
            try
            {
                List<Bundle>? b = Fscheckpoint.ParseBundlesWithDefaultPrefix(vals, Str(want, "default_prefix"));
                json = Fscheckpoint.BundlesToGoJson(b);
                hasPrefixes = Fscheckpoint.HasPrefixes(b);
            }
            catch (FormatException e)
            {
                err = e.Message;
            }
            Assert.True(Str(want, "error") == err, $"{label}: error {err}");
            Assert.True(Str(want, "json") == json, $"{label}: json {json}");
            Assert.True(want.GetProperty("has_prefixes").GetBoolean() == hasPrefixes, label);
            n++;
        }
        Assert.True(n > 30);
    }

    [Fact]
    public void ManifestsMatchGo()
    {
        string[] lines = Golden.Lines("fscheckpoint", "manifests.txt");
        for (int i = 0; i < lines.Length - 1; i++)
        {
            JsonElement want = JsonDocument.Parse(lines[i]).RootElement;
            byte[] wire = Convert.FromHexString(Str(want, "proto"));
            Fspb.Manifest pb = Fspb.Manifest.Parser.ParseFrom(wire);
            Assert.Equal(Str(want, "proto"), Convert.ToHexStringLower(pb.ToDeterministicByteArray()));
            Assert.Equal(Str(want, "json"), Fscheckpoint.FromProto(pb).ToGoJson());
        }
        Assert.Equal(lines[^1], Fscheckpoint.ToGoJson(new ResourceID("c", "/p")));
    }

    private static string EnumName<T>(T v)
        where T : struct, Enum =>
        typeof(T).GetField(v.ToString())!.GetCustomAttribute<OriginalNameAttribute>()!.Name;

    [Fact]
    public void FsmetricRegistrationMatchesGo()
    {
        var set = new MetricSet(new MetricGoldenTests.Capture());
        _ = new Fsmetric.Metrics(set);
        Assert.Null(set.Initialize());
        Assert.Null(set.GetMetricRegistration(out MetricRegistration? reg));
        var got = reg!.Metrics
            .Where(md => md.Name.StartsWith("/fs/", StringComparison.Ordinal) || md.Name.StartsWith("/gofer/", StringComparison.Ordinal) || md.Name.StartsWith("/in_memory_file/", StringComparison.Ordinal))
            .OrderBy(md => md.Name, StringComparer.Ordinal)
            .Select(md => string.Join('\t', md.Name, md.PrometheusName, md.Cumulative ? "true" : "false", md.Sync ? "true" : "false",
                EnumName(md.Type), EnumName(md.Units), md.Description, md.Fields.Count.ToString(System.Globalization.CultureInfo.InvariantCulture)))
            .ToArray();
        Assert.Equal(Golden.Lines("fsmetric", "registration.txt"), got);
    }

    [Fact]
    public void FsmetricReadWaitRecordsOnlyWhenEnabled()
    {
        var set = new MetricSet(new MetricGoldenTests.Capture());
        var m = new Fsmetric.Metrics(set);
        bool saved = Fsmetric.RecordWaitTime;
        try
        {
            Fsmetric.RecordWaitTime = false;
            Assert.Equal(0, Fsmetric.StartReadWait());
            Fsmetric.FinishReadWait(m.ReadWait, 0);
            Assert.Equal(0UL, m.ReadWait.Value());
            Fsmetric.RecordWaitTime = true;
            long start = Fsmetric.StartReadWait();
            Assert.NotEqual(0, start);
            Fsmetric.FinishReadWait(m.ReadWait, start - 1000);
            Assert.True(m.ReadWait.Value() >= 1000);
        }
        finally
        {
            Fsmetric.RecordWaitTime = saved;
        }
    }

    [Fact]
    public void CoverageIsTheDefaultBuild()
    {
        Assert.False(Coverage.Available());
        Assert.False(Coverage.KcovSupported());
        Assert.Null(Coverage.Report());
        using var ms = new MemoryStream();
        Assert.Equal(0, Coverage.ConsumeCoverageData(ms));
        Assert.Null(Coverage.Symbolize(TextWriter.Null, 1));
        Assert.Null(Coverage.WriteAllBlocks(TextWriter.Null));
    }
}
