package main

// Go side of the blockdev comparison. The C# twin lives in
// bench/Gvx.Benchmarks/BlockdevBench.cs under the same names.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/blockdev"
)

func BenchmarkBlockdev(b *testing.B) {
	b.Run("Request", func(b *testing.B) {
		s := blockdev.NewStats(nil)
		for b.Loop() {
			r := s.Begin()
			s.End(blockdev.Read, r, 4096)
		}
	})
	b.Run("Snapshot", func(b *testing.B) {
		s := blockdev.NewStats(nil)
		s.Add(blockdev.Read, 4096)
		for b.Loop() {
			sink += s.Snapshot().ReadsCompleted
		}
	})
	b.Run("FirstTouchClaim", func(b *testing.B) {
		ft := blockdev.NewFirstTouch(1 << 26)
		var off uint64
		for b.Loop() {
			sink += ft.Claim(off, 64<<10)
			off = (off + 64<<10) & (1<<26 - 1)
		}
	})
}
