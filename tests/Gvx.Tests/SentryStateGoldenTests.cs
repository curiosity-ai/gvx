// Tests pkg/sentry/state (Gvx.Sentry.State) against
// oracle/golden_sentrystate.go, plus the save orchestration with a stand-in
// kernel save.

using System.IO.Compression;
using System.Security.Cryptography;
using Gvx.Compressio;
using Gvx.State.Statefile;
using SentryState = Gvx.Sentry.State.State;
using SaveOpts = Gvx.Sentry.State.SaveOpts;

namespace Gvx.Tests;

[Collection(SentryStateCollection.Name)]
public class SentryStateGoldenTests
{
    private static string MapText(IReadOnlyDictionary<string, string>? m) =>
        m is null
            ? "nil"
            : "{" + string.Join(",", m.Keys.Order(StringComparer.Ordinal).Select(k => GoText.Quote(k) + "=" + GoText.Quote(m[k]))) + "}";

    /// <summary>NewStatefileReader opens the Go state files as Go does, and records the previous metadata.</summary>
    [Fact]
    public void ReaderMatchesGo()
    {
        string dir = Path.GetDirectoryName(Golden.PathOf("statefile", "empty.bin"))!;
        byte[] key = OracleData.PatternBytes(32, 77);
        var lines = new List<string>();
        SentryState.PreviousMetadata = null;
        foreach (string path in Directory.GetFiles(dir).Where(p => p.EndsWith(".bin", StringComparison.Ordinal) || p.EndsWith(".bin.gz", StringComparison.Ordinal)).Order(StringComparer.Ordinal))
        {
            byte[] b = File.ReadAllBytes(path);
            if (path.EndsWith(".gz", StringComparison.Ordinal))
            {
                using var zr = new GZipStream(new MemoryStream(b), CompressionMode.Decompress);
                var ms = new MemoryStream();
                zr.CopyTo(ms);
                b = ms.ToArray();
            }
            foreach (byte[]? k in new[] { null, key })
            {
                string meta = "-", err = "-", n = "-", sum = "-", verify = "-";
                try
                {
                    using Stream r = SentryState.NewStatefileReader(new MemoryStream(b), k, out var m);
                    meta = MapText(m);
                    var data = new MemoryStream();
                    try
                    {
                        r.CopyTo(data);
                    }
                    catch (IOException e)
                    {
                        err = "read: " + e.Message;
                    }
                    byte[] got = data.ToArray();
                    n = got.Length.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    sum = Convert.ToHexStringLower(SHA256.HashData(got))[..16];
                    try
                    {
                        ((VerifiableStream)r).Verify();
                    }
                    catch (IOException e)
                    {
                        verify = e.Message;
                    }
                }
                catch (IOException e)
                {
                    err = e.Message;
                }
                lines.Add($"{Path.GetFileName(path)}\t{(k is null ? "false" : "true")}\t{meta}\t{err}\t{n}\t{sum}\t{verify}\t{MapText(SentryState.PreviousMetadata)}");
            }
        }
        Assert.Equal(Golden.Lines("sentrystate", "reader.txt"), lines);
    }

    /// <summary>The usage metadata adds the totals of previous runs, as Save does.</summary>
    [Fact]
    public void SupplementUsage()
    {
        var m = new Dictionary<string, string>();
        SentryState.SupplementUsage(m, 1_500_000_000, 0, null);
        Assert.Equal("1.5s", m[SentryState.GvisorCPUUsageKey]);
        Assert.False(m.ContainsKey(SentryState.GvisorWallTimeKey));

        var prev = new Dictionary<string, string>
        {
            [SentryState.GvisorCPUUsageKey] = "2m",
            [SentryState.GvisorWallTimeKey] = "1h0m0.25s",
        };
        SentryState.SupplementUsage(m, 1_000, 3_000_000_000, prev);
        Assert.Equal("2m0.000001s", m[SentryState.GvisorCPUUsageKey]);
        Assert.Equal("1h0m3.25s", m[SentryState.GvisorWallTimeKey]);

        // A bad previous value counts as zero, as Go's ParseDuration result does.
        SentryState.SupplementUsage(m, 7, 0, new Dictionary<string, string> { [SentryState.GvisorCPUUsageKey] = "bogus" });
        Assert.Equal("7ns", m[SentryState.GvisorCPUUsageKey]);
        Assert.Equal(12L, SentryState.AddPreviousCPUUsage(5, new Dictionary<string, string> { ["cpu_usage"] = "7ns" }));
    }

    /// <summary>The TSC keys come from the timekeeper snapshot, or are left out without a TSC platform.</summary>
    [Fact]
    public void TSCMetadata()
    {
        var m = new Dictionary<string, string>();
        SentryState.AddTSCSaveMetadata(m, new Gvx.Sentry.Time.TSCSnapshot(10, 20, 30), null);
        Assert.Equal("10", m["gvisor_tsc_snapshot_cycle"]);
        Assert.Equal("30", m["gvisor_tsc_snapshot_frequency"]);
        Assert.Equal("20", m["gvisor_tsc_snapshot_realtime_nsec"]);
        var none = new Dictionary<string, string>();
        SentryState.AddTSCSaveMetadata(none, null, null);
        Assert.Empty(none);
    }

    [Fact]
    public void CPUTimeAdvances()
    {
        Assert.Null(SentryState.CPUTime(out long a));
        long x = 0;
        for (int i = 0; i < 5_000_000; i++)
        {
            x += i ^ (x >> 3);
        }
        Assert.Null(SentryState.CPUTime(out long b));
        Assert.True(b > a && a > 0, $"{a} {b} {x}");
    }

    /// <summary>Close releases each owned resource once.</summary>
    [Fact]
    public void CloseReleasesResources()
    {
        var dst = new MemoryStream();
        var pm = new MemoryStream();
        var o = new SaveOpts { Destination = dst, PagesMetadata = pm };
        Assert.Null(o.Close());
        Assert.Null(o.Destination);
        Assert.Null(o.PagesMetadata);
        Assert.False(dst.CanWrite);
        Assert.False(pm.CanWrite);
        Assert.Null(o.Close());
    }
}

[CollectionDefinition(Name)]
public sealed class SentryStateCollection
{
    /// <summary>Tests that use the package's previous metadata run one at a time.</summary>
    public const string Name = "SentryState";
}
