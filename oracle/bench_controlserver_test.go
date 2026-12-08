package main

// Go side of the controlapi metrics filter comparison. The C# twin lives in
// bench/Gvx.Benchmarks/ControlserverBench.cs under the same name.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/prometheus"
	"z.gfire.dev/gvx/pkg/sentry/control/controlapi"
)

// BenchmarkControlapiMetricsFilter builds the export filter, as each
// Metrics.Export call does, and applies it to a few metric names.
func BenchmarkControlapiMetricsFilter(b *testing.B) {
	opts := controlapi.MetricsExportOpts{OnlyMetrics: "^gvisor_(fs|net)_"}
	ms := []*prometheus.Metric{{Name: "gvisor_fs_opens"}, {Name: "gvisor_net_tx_bytes"}, {Name: "process_cpu_seconds"}, {Name: "gvisor_sentry_mem"}}
	for b.Loop() {
		f, err := opts.FilterFunc()
		if err != nil {
			b.Fatal(err)
		}
		for _, m := range ms {
			if f(m) {
				sink++
			}
		}
	}
}
