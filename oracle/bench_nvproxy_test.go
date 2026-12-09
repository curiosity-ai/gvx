package main

// Benchmark of nvproxy's driver ABI construction, which Register and restore
// run: it builds the handler tables of the latest driver version and lists
// their keys. The C# twin is bench/Gvx.Benchmarks/NvproxyBench.cs.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy"
)

func BenchmarkNvproxySupportedIoctls(b *testing.B) {
	nvproxy.Init()
	v := nvproxy.LatestDriver()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, _, ok := nvproxy.SupportedIoctlsNumbers(v); !ok {
			b.Fatal("unsupported version")
		}
	}
}
