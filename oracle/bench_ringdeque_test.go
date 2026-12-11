package main

// Go side of the ringdeque comparison. The C# twin lives in
// bench/Gvx.Benchmarks/SmallPkgBenchmarks.cs under the same name.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/ringdeque"
)

func BenchmarkRingdeque(b *testing.B) {
	b.Run("PushBackPopFront", func(b *testing.B) {
		// A FIFO holding 64 items; each iteration cycles 64 more through it.
		var d ringdeque.Deque[uint64]
		for i := uint64(0); i < 64; i++ {
			d.PushBack(i)
		}
		for b.Loop() {
			for i := uint64(0); i < 64; i++ {
				d.PushBack(i)
				sink += d.PopFront()
			}
		}
	})
	b.Run("PushFrontPopBack", func(b *testing.B) {
		var d ringdeque.Deque[uint64]
		for i := uint64(0); i < 64; i++ {
			d.PushFront(i)
		}
		for b.Loop() {
			for i := uint64(0); i < 64; i++ {
				d.PushFront(i)
				sink += d.PopBack()
			}
		}
	})
}
