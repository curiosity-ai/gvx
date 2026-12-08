// C# twin of oracle/bench_controlserver_test.go: the controlapi metrics
// export filter.

using BenchmarkDotNet.Attributes;
using Gvx.Sentry.Control.Controlapi;
using PromMetric = Gvx.Prometheus.Metric;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class ControlserverBench
{
    private static readonly MetricsExportOpts s_opts = new() { OnlyMetrics = "^gvisor_(fs|net)_" };

    private static readonly PromMetric[] s_metrics =
    [
        new() { Name = "gvisor_fs_opens" }, new() { Name = "gvisor_net_tx_bytes" },
        new() { Name = "process_cpu_seconds" }, new() { Name = "gvisor_sentry_mem" },
    ];

    [Benchmark]
    public int ControlapiMetricsFilter()
    {
        Func<PromMetric, bool> f = s_opts.FilterFunc()!;
        int hits = 0;
        foreach (PromMetric m in s_metrics)
        {
            if (f(m))
            {
                hits++;
            }
        }
        return hits;
    }
}
