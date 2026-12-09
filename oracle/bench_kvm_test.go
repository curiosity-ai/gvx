package main

// Go side of the kvm engine comparison: vCPU acquisition and address space
// mapping over the scripted /dev/kvm of oracle/kvmshadow (package kvmbench).
// The C# twin is bench/Gvx.Benchmarks/KvmBench.cs under the same names.

import (
	"io"
	"testing"

	"gvx.oracle/testdata/kvmbench"
	"z.gfire.dev/gvx/pkg/log"
)

func BenchmarkKvmEngine(b *testing.B) {
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	bench := kvmbench.NewBench()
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
