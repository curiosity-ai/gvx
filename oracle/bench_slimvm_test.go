package main

// Go side of the slimvm engine comparison: vCPU acquisition and address space
// mapping over the scripted /dev/slimvm of oracle/slimvmshadow (package slimvmbench).
// The C# twin is bench/Gvx.Benchmarks/SlimvmBench.cs under the same names.

import (
	"io"
	"testing"

	"gvx.oracle/testdata/slimvmbench"
	"z.gfire.dev/gvx/pkg/log"
)

func BenchmarkSlimvmEngine(b *testing.B) {
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	bench := slimvmbench.NewBench()
	log.SetTarget(oldTarget)
	b.Run("GetPut", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			bench.GetPut()
		}
	})
	b.Run("MapUnmap", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			bench.MapUnmap()
		}
	})
}
