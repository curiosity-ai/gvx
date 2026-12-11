package main

import "path/filepath"

func init() { registerGolden("cpubandwidth", goldenCPUBandwidth) }

// goldenCPUBandwidth writes budget.txt: random scenarios that drive the CPU
// budget of pkg/sentry/kernel/cpu_bandwidth_xplat.go (cpu.max) on a fake
// clock. The file needs only a Kernel type for its counter map, so a shadow
// build copies it alone and emitter oracle/cpubandwidthshadow/emit.go
// supplies the Kernel and the driver.
func goldenCPUBandwidth(dir string) error {
	return runOSShadow(osShadow{
		src:     "pkg/sentry/kernel",
		pkg:     "kernel",
		files:   []string{"cpu_bandwidth_xplat.go"},
		emitDir: "cpubandwidthshadow",
		module:  "z.gfire.dev/gvx/cpubandwidthshadow",
	}, filepath.Join(dir, "budget.txt"))
}
