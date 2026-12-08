using BenchmarkDotNet.Attributes;
using Gvx.Bpf;
using Gvx.Tests;
using BpfPkg = Gvx.Bpf.Bpf;
using SeccompProgram = Gvx.Seccomp.Program;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_seccomp_test.go. The rules come from
// tests/golden/seccomp/bench_rules.txt and the inputs from
// tests/golden/bpf/bench_inputs.bin, which hold the same data as the oracle's
// scRealisticRules and scBenchInputs.

[Config(typeof(PortConfig))]
public class SeccompBench
{
    private const int InputSize = 64;
    private SeccompProgram _build = new();
    private Gvx.Bpf.Program _filter;
    private byte[] _inputs = [];

    private static SeccompProgram Load()
    {
        string[] lines = File.ReadAllLines(Data.Golden("seccomp", "bench_rules.txt"));
        return new SeccompProgram
        {
            Options = SeccompText.ParseOptions(lines[0][4..], null),
            RuleSets = [.. lines.Skip(1).Select(l => SeccompText.ParseRuleSet(l[3..]))],
        };
    }

    [GlobalSetup]
    public void Setup()
    {
        // Build rewrites Or rules in place, as Go does; later iterations start
        // from the rewritten rules on both sides.
        _build = Load();
        _filter = BpfPkg.Compile(Load().Build(out _), false);
        _inputs = File.ReadAllBytes(Data.Golden("bpf", "bench_inputs.bin"));
    }

    [Benchmark(Description = "Seccomp/Build")]
    public int Build() => _build.Build(out _).Length;

    [Benchmark(Description = "Seccomp/Eval")]
    public ulong Eval()
    {
        ulong sum = 0;
        ReadOnlySpan<byte> all = _inputs;
        for (int off = 0; off + InputSize <= all.Length; off += InputSize)
        {
            BpfPkg.TryExec<NativeEndian>(_filter, all.Slice(off, InputSize), out uint v, out _);
            sum += v;
        }
        return sum;
    }
}
