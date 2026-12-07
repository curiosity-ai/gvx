package main

// Go side of the ilist comparison. The C# twin lives in
// bench/Gvx.Benchmarks/SmallPkgBenchmarks.cs under the same name.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/ilist"
)

type benchIlistElem struct {
	ilist.Entry
	id int
}

func BenchmarkIlist(b *testing.B) {
	elems := make([]*benchIlistElem, 64)
	for i := range elems {
		elems[i] = &benchIlistElem{id: i}
	}
	b.Run("PushBackRemove", func(b *testing.B) {
		var l ilist.List
		for b.Loop() {
			for _, e := range elems {
				l.PushBack(e)
			}
			for _, e := range elems {
				l.Remove(e)
			}
		}
	})
	b.Run("Iterate", func(b *testing.B) {
		var l ilist.List
		for _, e := range elems {
			l.PushBack(e)
		}
		for b.Loop() {
			for e := l.Front(); e != nil; e = e.Next() {
				sink += uint64(e.(*benchIlistElem).id)
			}
		}
	})
}
