package main

// Go side of the bpf comparison. The C# twin lives in
// bench/Gvx.Benchmarks/BpfBench.cs under the same names.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/bpf"
)

// BenchmarkBpf runs a seccomp filter built by pkg/seccomp (the same one
// written to tests/golden/bpf/bench_filter.bin) over 16 seccomp_data inputs
// per op.
func BenchmarkBpf(b *testing.B) {
	prog, err := bpf.Compile(bpfBenchFilter(), false)
	if err != nil {
		b.Fatal(err)
	}
	inputs := bpfBenchInputs()
	b.Run("Exec", func(b *testing.B) {
		for b.Loop() {
			for _, in := range inputs {
				v, _ := bpf.Exec[bpf.NativeEndian](prog, in)
				sink += uint64(v)
			}
		}
	})
	b.Run("InstrumentedExec", func(b *testing.B) {
		var metrics bpf.ExecutionMetrics
		for b.Loop() {
			for _, in := range inputs {
				_ = bpf.InstrumentedExecWithMetrics[bpf.NativeEndian](prog, in, &metrics)
				sink += uint64(metrics.ReturnValue)
			}
		}
	})
	b.Run("Compile", func(b *testing.B) {
		raw := bpfBenchRawFilter()
		scratch := make([]bpf.Instruction, len(raw))
		for b.Loop() {
			// Compile optimizes in place, so each op starts from a fresh copy.
			copy(scratch, raw)
			p, err := bpf.Compile(scratch, true)
			if err != nil {
				b.Fatal(err)
			}
			sink += uint64(p.Length())
		}
	})
}
