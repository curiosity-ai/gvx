package main

// Go side of the segment set comparison. The C# twin lives in
// bench/Gvx.Benchmarks/SegmentBench.cs under the same names. Both use the
// unwaste_set.go instantiation (uint64 keys, minDegree 10, trackGaps 1).

import "testing"

// segBenchKeys returns 1000 scattered keys (an LCG, matched in C#).
func segBenchKeys() []uint64 {
	keys := make([]uint64, 1000)
	x := uint64(12345)
	for i := range keys {
		x = x*6364136223846793005 + 1442695040888963407
		keys[i] = (x >> 33) % 100000 * 16
	}
	return keys
}

func BenchmarkSegment(b *testing.B) {
	keys := segBenchKeys()
	b.Run("Insert", func(b *testing.B) {
		var s segGapSet
		for b.Loop() {
			for _, k := range keys {
				// Values never line up, so nothing merges.
				s.TryInsertRange(segGapRange{k, k + 8}, k*3)
			}
			sink += uint64(s.countSegments())
			s.RemoveAll()
		}
	})
	b.Run("Find", func(b *testing.B) {
		var s segGapSet
		for _, k := range keys {
			s.TryInsertRange(segGapRange{k, k + 8}, k*3)
		}
		for b.Loop() {
			for _, k := range keys {
				seg, gap := s.Find(k + 4)
				if seg.Ok() {
					sink += seg.Value()
				} else {
					sink += gap.End()
				}
			}
		}
	})
}
