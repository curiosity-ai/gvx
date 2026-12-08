// Compares the start of the hypervisor platforms with Go on the same host:
// the "hypervisor" step of oracle/hostgolden (hypervisor.go). Without WHPX or
// Hypervisor.framework, both sides fail in capability probing with the same
// text; with one, both start a platform and close it.

using System.Runtime.InteropServices;
using Gvx.Sentry.Platform.Hvf;
using Gvx.Sentry.Platform.Whpx;

namespace Gvx.Tests;

[Trait("Category", HostGolden.Category)]
public sealed class HypervisorHostGoldenTests
{
    private static string Q(string s) => GoText.Quote(s);

    [Fact]
    public void MatchesHostGo()
    {
        string[] golden = HostGolden.Lines("hypervisor");
        List<string> got = [];
        Exception? err = Whpx.New(out WhpxPlatform? wp);
        got.Add(err is null ? $"whpx ok {Q(wp!.Close()?.Message ?? "<nil>")}" : $"whpx err {Q(err.Message)}");
        if (OperatingSystem.IsMacOS() && RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            got.Add("hvf unsupported darwin/amd64");
        }
        else
        {
            Environment.SetEnvironmentVariable("GVX_HVF_SIGNED", "1");
            got.Add($"hvf symbols {(Hvf.FrameworkSymbolsLoaded() ? "true" : "false")}");
            Exception? herr = Hvf.New(out HvfPlatform? hp);
            got.Add(herr is null ? $"hvf ok {Q(hp!.Close()?.Message ?? "<nil>")}" : $"hvf err {Q(herr.Message)}");
        }
        Assert.Equal(golden, got);
    }
}
