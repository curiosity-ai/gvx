using BenchmarkDotNet.Attributes;
using Gvx.Bpf;
using BpfPkg = Gvx.Bpf.Bpf;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_bpf_test.go. The filter and inputs come from
// tests/golden/bpf, which the oracle writes with the same helpers.

[Config(typeof(PortConfig))]
public class BpfBench
{
    private const int InputSize = 64;
    private Gvx.Bpf.Program _prog;
    private Instruction[] _raw = [];
    private byte[] _inputs = [];
    private readonly ExecutionMetrics _metrics = new();

    [GlobalSetup]
    public void Setup()
    {
        _prog = BpfPkg.Compile(BpfPkg.ParseBytecode(File.ReadAllBytes(Data.Golden("bpf", "bench_filter.bin"))), false);
        _raw = BpfPkg.ParseBytecode(File.ReadAllBytes(Data.Golden("bpf", "bench_raw_filter.bin")));
        _inputs = File.ReadAllBytes(Data.Golden("bpf", "bench_inputs.bin"));
    }

    [Benchmark(Description = "Bpf/Exec")]
    public ulong Exec()
    {
        ulong sum = 0;
        ReadOnlySpan<byte> all = _inputs;
        for (int off = 0; off + InputSize <= all.Length; off += InputSize)
        {
            BpfPkg.TryExec<NativeEndian>(_prog, all.Slice(off, InputSize), out uint v, out _);
            sum += v;
        }
        return sum;
    }

    [Benchmark(Description = "Bpf/InstrumentedExec")]
    public ulong InstrumentedExec()
    {
        ulong sum = 0;
        ReadOnlySpan<byte> all = _inputs;
        for (int off = 0; off + InputSize <= all.Length; off += InputSize)
        {
            BpfPkg.InstrumentedExecWithMetrics<NativeEndian>(_prog, all.Slice(off, InputSize), _metrics);
            sum += _metrics.ReturnValue;
        }
        return sum;
    }

    [Benchmark(Description = "Bpf/Compile")]
    public int Compile() => BpfPkg.Compile(_raw, true).Length;
}
