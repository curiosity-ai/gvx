package main

// Go side of the pagetables comparison (amd64, 4-level). The C# twins live
// in bench/Gvx.Benchmarks/PagetablesBench.cs under the same names. Each op
// runs 1024 times per iteration.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
)

const pagetablesBenchOps = 1024

func pagetablesBenchTables() *pagetables.PageTables {
	pagetables.DisableLA57()
	return pagetables.New(pagetables.NewRuntimeAllocator())
}

var pagetablesBenchOpts = pagetables.MapOpts{
	AccessType: hostarch.ReadWrite,
	User:       true,
}

func BenchmarkPagetables(b *testing.B) {
	b.Run("MapPages", func(b *testing.B) {
		pt := pagetablesBenchTables()
		var prev uint64
		for b.Loop() {
			for i := uintptr(0); i < pagetablesBenchOps; i++ {
				if pt.Map(hostarch.Addr(0x400000+i<<12), 1<<12, pagetablesBenchOpts, 0x10000000+i<<12) {
					prev++
				}
			}
		}
		sink += prev
	})
	b.Run("Lookup", func(b *testing.B) {
		pt := pagetablesBenchTables()
		pt.Map(0x400000, pagetablesBenchOps<<12, pagetablesBenchOpts, 0x10000000)
		var acc uint64
		for b.Loop() {
			for i := uintptr(0); i < pagetablesBenchOps; i++ {
				_, p, _, _ := pt.Lookup(hostarch.Addr(0x400000+i<<12+i), false)
				acc += uint64(p)
			}
		}
		sink += acc
	})
	b.Run("MapUnmapRange", func(b *testing.B) {
		pt := pagetablesBenchTables()
		a := pt.Allocator.(*pagetables.RuntimeAllocator)
		var acc uint64
		for b.Loop() {
			for i := uintptr(0); i < pagetablesBenchOps/64; i++ {
				va := hostarch.Addr(0x40000000 + i<<21)
				pt.Map(va, 64<<12, pagetablesBenchOpts, 0x10000000)
				if pt.Unmap(va, 64<<12) {
					acc++
				}
			}
			a.Recycle()
		}
		sink += acc
	})
}
