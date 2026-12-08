package main

import "path/filepath"

func init() { registerGolden("whpx", goldenWhpx) }

// whpxShadowFiles are the files of .references/pkg/sentry/platform/whpx that
// the shadow compiles: every portable file and the amd64 vCPU file. The
// backend over WinHvPlatform.dll and the counter assembly stay out; the
// emitter supplies a scripted backend and a scripted counter.
var whpxShadowFiles = []string{
	"abi.go", "address_space.go", "backend.go", "context.go", "exitctx.go", "fault.go",
	"features_amd64.go", "fp.go", "gpa.go", "kernel.go", "layout.go", "ptalloc.go",
	"segments_x86.go", "stubgen_a64.go", "stubgen_x86.go", "vcpu.go", "vcpu_amd64.go",
	"vcpu_fp.go", "vdso_counter.go", "vector.go", "whpx.go",
}

// goldenWhpx writes whpx.txt: the pure logic of pkg/sentry/platform/whpx
// (stub generators, exit decoding, trap classification, vector state, FP
// converters, register batches, GPA allocation) and engine scenarios that
// drive newPlatform, AddressSpace, and Context.Switch over a scripted
// backend. See oracle/whpxshadow/emit.go for the format. The shadow drops the
// host probes (CPUID, FSGSBASE, the XSAVE layout), whose emitter versions
// return fixed values. The engine runs the amd64 files: the oracle host is
// linux/amd64, and pkg/ring0/pagetables builds for one architecture.
func goldenWhpx(dir string) error {
	return runOSShadow(osShadow{
		src:     "pkg/sentry/platform/whpx",
		pkg:     "whpx",
		files:   whpxShadowFiles,
		drop:    []string{"hostCPUPABits", "hostSupportsFSGSBase", "hostVectorState"},
		emitDir: "whpxshadow",
	}, filepath.Join(dir, "whpx.txt"))
}
