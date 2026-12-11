using BenchmarkDotNet.Attributes;
using Gvx.Cpuid.Amd64;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_cpuid_test.go.

[Config(typeof(PortConfig))]
public class CpuidBench
{
    private FeatureSet _fs;
    private Feature[] _all = [];

    [GlobalSetup]
    public void Setup()
    {
        // The Skylake server table of benchCpuidStatic.
        var s = new Static();
        s[new In(0)] = new Out(0x16, 0x756e6547, 0x6c65746e, 0x49656e69);
        s[new In(1)] = new Out(0x50654, 0x00100800, 0x7ffefbff, 0xbfebfbff);
        s[new In(4, 0)] = new Out(0x1c004121, 0x01c0003f, 0x3f, 0);
        s[new In(4, 1)] = new Out(0x1c004122, 0x01c0003f, 0x3f, 0);
        s[new In(7)] = new Out(0, 0xd39ffffb, 0x8, 0xbc002400);
        s[new In(0xd)] = new Out(0x2ff, 0xa88, 0xa88, 0);
        s[new In(0xd, 1)] = new Out(0xf, 0xa08, 0, 0);
        s[new In(0x80000000)] = new Out(0x80000008, 0, 0, 0);
        s[new In(0x80000001)] = new Out(0, 0, 0x121, 0x2c100800);
        s[new In(0x80000008)] = new Out(0x302e, 0, 0, 0);
        _fs = s.ToFeatureSet();
        _all = X86.AllFeatures();
    }

    [Benchmark(Description = "Cpuid/HasFeature")]
    public int HasFeature()
    {
        int n = 0;
        foreach (Feature f in _all)
        {
            if (_fs.HasFeature(f))
            {
                n++;
            }
        }
        return n;
    }

    [Benchmark(Description = "Cpuid/UseXsavec")]
    public bool UseXsavec() => _fs.UseXsavec();

    [Benchmark(Description = "Cpuid/FlagString")]
    public int FlagString() => _fs.FlagString().Length;

    [Benchmark(Description = "Cpuid/Fixed")]
    public uint Fixed() => _fs.Fixed().CacheLine();
}
