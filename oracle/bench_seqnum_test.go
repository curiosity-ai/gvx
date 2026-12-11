package main

// Go side of the seqnum comparison. The C# twin lives in
// bench/Gvx.Benchmarks/SmallPkgBenchmarks.cs under the same name.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip/seqnum"
)

// seqnumPairs returns 1024 (v, w) pairs from xorshift64, with w within
// 32 KiB of v so that the comparisons cross the wrap at random. The C# twin
// uses the same generator.
func seqnumPairs() ([]seqnum.Value, []seqnum.Value) {
	x := uint64(88172645463325252)
	next := func() uint64 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		return x
	}
	vs := make([]seqnum.Value, 1024)
	ws := make([]seqnum.Value, 1024)
	for i := range vs {
		r := next()
		vs[i] = seqnum.Value(uint32(r))
		ws[i] = seqnum.Value(uint32(r) + uint32(r>>32)&0xffff - 0x8000)
	}
	return vs, ws
}

func BenchmarkSeqnum(b *testing.B) {
	vs, ws := seqnumPairs()
	b.Run("LessThan", func(b *testing.B) {
		for b.Loop() {
			n := 0
			for i := range vs {
				if vs[i].LessThan(ws[i]) {
					n++
				}
			}
			sink += uint64(n)
		}
	})
	b.Run("InWindow", func(b *testing.B) {
		for b.Loop() {
			n := 0
			for i := range vs {
				if ws[i].InWindow(vs[i], 0x4000) {
					n++
				}
			}
			sink += uint64(n)
		}
	})
}
