// C# twin of oracle/bench_nvproxy_test.go: builds the handler tables of the
// latest nvproxy driver version and lists their keys.
using BenchmarkDotNet.Attributes;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using NvproxyPkg = Gvx.Sentry.Devices.Nvproxy.Nvproxy;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class NvproxyBench
{
    private DriverVersion _v;

    [GlobalSetup]
    public void Setup()
    {
        NvproxyPkg.Init();
        _v = NvproxyPkg.LatestDriver();
    }

    [Benchmark(Description = "NvproxySupportedIoctls")]
    public bool SupportedIoctls() => NvproxyPkg.SupportedIoctlsNumbers(_v, out _, out _, out _, out _);
}
