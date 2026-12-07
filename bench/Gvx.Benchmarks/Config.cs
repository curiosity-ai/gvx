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
        AddJob(Job.Default.WithWarmupCount(3).WithIterationCount(10).WithId("port"));
        AddDiagnoser(MemoryDiagnoser.Default);
        AddExporter(JsonExporter.Full);
    }
}
