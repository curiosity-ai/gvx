// Twin of oracle/bench_shimrunsccmd_test.go: the ps table parse behind
// Runsc.Top and the shim log path format.

using System.Text;
using BenchmarkDotNet.Attributes;
using Gvx.Shim.GoRunc;
using Gvx.Shim.V1.Runsccmd;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class ShimRunsccmdBench
{
    private byte[] _ps = [];

    [GlobalSetup]
    public void Setup()
    {
        var sb = new StringBuilder();
        sb.Append("UID       PID   PPID  C STIME TTY          TIME CMD\n");
        for (int i = 0; i < 64; i++)
        {
            sb.Append(System.Globalization.CultureInfo.InvariantCulture, $"root      {100 + i}     1  0 10:{i % 60:D2} ?        00:00:{i % 60:D2} /bin/worker --id {i} --mode fast\n");
        }
        _ps = Encoding.ASCII.GetBytes(sb.ToString());
        if (Top() != 64)
        {
            throw new InvalidOperationException("ShimRunsccmd setup failed");
        }
    }

    [Benchmark(Description = "ShimRunsccmd/Top")]
    public int Top() => Runc.ParsePSOutput(_ps).Processes!.Count;

    [Benchmark(Description = "ShimRunsccmd/FormatLog")]
    public string FormatLog() => Runsccmd.FormatShimLogPath("/var/log/gvx/%ID%/", "0123456789abcdef");
}
