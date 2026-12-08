package main

// Go side of the pkg/sentry/time comparison. The C# twins live in
// bench/Gvx.Benchmarks/SentryTimeBench.cs under the same names. Each op runs
// 1024 times per iteration.

import (
	"testing"
	_ "unsafe" // go:linkname

	stime "z.gfire.dev/gvx/pkg/sentry/time"
)

//go:linkname stimeErrorAdjust z.gfire.dev/gvx/pkg/sentry/time.errorAdjust
func stimeErrorAdjust(prevParams stime.Parameters, newParams stime.Parameters, now stime.TSCValue) (stime.Parameters, stime.ReferenceNS, error)

func BenchmarkSentryTime(b *testing.B) {
	b.Run("ComputeTime", func(b *testing.B) {
		p := stime.Parameters{BaseCycles: 1000, BaseRef: 5_000_000_000, Frequency: 2_400_000_000}
		var acc int64
		for b.Loop() {
			for i := int64(0); i < 1024; i++ {
				v, _ := p.ComputeTime(stime.TSCValue(1000 + i*977_123))
				acc += v
			}
		}
		sink += uint64(acc)
	})
	b.Run("ErrorAdjust", func(b *testing.B) {
		prev := stime.Parameters{BaseCycles: 1000, BaseRef: 5_000_000_000, Frequency: 2_400_000_000}
		var acc int64
		for b.Loop() {
			for i := int64(0); i < 1024; i++ {
				nw := stime.Parameters{
					BaseCycles: prev.BaseCycles + 2_400_000_000 + stime.TSCValue(i),
					BaseRef:    prev.BaseRef + 1_000_000_000 + stime.ReferenceNS(i*1000),
					Frequency:  2_400_000_000 + uint64(i),
				}
				adj, e, err := stimeErrorAdjust(prev, nw, nw.BaseCycles)
				if err != nil {
					b.Fatal(err)
				}
				acc += int64(adj.Frequency) + int64(e)
			}
		}
		sink += uint64(acc)
	})
}
