using Gvx.Runsc.Metricserver.Containermetrics;
using Gvx.Time;

namespace Gvx.Tests;

/// <summary>
/// runsc/metricserver/containermetrics labels. The expected values come from
/// Go: time.Unix(sec, nsec).UTC().String() and the sha256 label of
/// SandboxPrometheusLabels for sandbox ID "sb".
/// </summary>
public class RunscContainermetricsTests
{
    [Theory]
    [InlineData(1700000000L, 0L, "2023-11-14 22:13:20 +0000 UTC", "37jmvob1tksrj")]
    [InlineData(1700000000L, 123456789L, "2023-11-14 22:13:20.123456789 +0000 UTC", "27z9z4hwf1rxy")]
    [InlineData(1700000000L, 120000000L, "2023-11-14 22:13:20.12 +0000 UTC", "610cdhfn9gpg")]
    public void IterationIDMatchesGo(long sec, long nsec, string utc, string id)
    {
        GoTime t = GoTime.FromUnix(sec, nsec);
        Assert.Equal(utc, Containermetrics.UtcString(t));
        Assert.Equal(id, Containermetrics.IterationID("sb", t));
    }

    [Fact]
    public void FormatBase36()
    {
        Assert.Equal("0", Containermetrics.FormatBase36(0));
        Assert.Equal("z", Containermetrics.FormatBase36(35));
        Assert.Equal("3w5e11264sgsf", Containermetrics.FormatBase36(ulong.MaxValue));
    }
}
