using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Diagnosers;
using BenchmarkDotNet.Exporters.Json;
using BenchmarkDotNet.Jobs;

namespace Gvx.Benchmarks;

/// <summary>Shared settings: short but stable runs, allocation tracking, JSON for the comparison script.</summary>
public sealed class PortConfig : ManualConfig
{
    public PortConfig()
    {
        // CI sets GVX_BENCH_SMOKE=1 to run each benchmark once as a smoke test.
        AddJob(Environment.GetEnvironmentVariable("GVX_BENCH_SMOKE") == "1"
            ? Job.Dry.WithId("port")
            : Job.Default.WithWarmupCount(3).WithIterationCount(10).WithId("port"));
        AddDiagnoser(MemoryDiagnoser.Default);
        AddExporter(JsonExporter.Full);
        // A loaded host can take longer than the default two minutes to build
        // the generated benchmark project.
        WithBuildTimeout(TimeSpan.FromMinutes(15));
    }
}
