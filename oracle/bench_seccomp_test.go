package main

// Go side of the seccomp comparison. The C# twin lives in
// bench/Gvx.Benchmarks/SeccompBench.cs under the same names.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/bpf"
)

// BenchmarkSeccomp builds the realistic filter of tests/golden/seccomp
// (scRealisticRules) and evaluates it over 16 seccomp_data inputs per op.
func BenchmarkSeccomp(b *testing.B) {
	b.Run("Build", func(b *testing.B) {
		// Build rewrites Or rules in place, as the C# port does; later
		// iterations start from the rewritten rules on both sides.
		p := scRealisticProgram()
		for b.Loop() {
			insns, _, err := p.Build()
			if err != nil {
				b.Fatal(err)
			}
			sink += uint64(len(insns))
		}
	})
	b.Run("Eval", func(b *testing.B) {
		insns, _, err := scRealisticProgram().Build()
		if err != nil {
			b.Fatal(err)
		}
		prog, err := bpf.Compile(insns, false)
		if err != nil {
			b.Fatal(err)
		}
		inputs := scBenchInputs()
		for b.Loop() {
			for _, in := range inputs {
				v, _ := bpf.Exec[bpf.NativeEndian](prog, in)
				sink += uint64(v)
			}
		}
	})
}
