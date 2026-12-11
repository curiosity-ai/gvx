package main

// Go side of the fspath comparison. The C# twin lives in
// bench/Gvx.Benchmarks/SmallPkgBenchmarks.cs under the same name.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/fspath"
)

func BenchmarkFspath(b *testing.B) {
	const p = "//usr/lib//x86_64-linux-gnu/libc.so.6/"
	b.Run("ParseIterate", func(b *testing.B) {
		for b.Loop() {
			pp := fspath.Parse(p)
			for it := pp.Begin; it.Ok(); it = it.Next() {
				sink += uint64(len(it.String()))
			}
		}
	})
	b.Run("BuilderPrepend", func(b *testing.B) {
		var bl fspath.Builder
		for b.Loop() {
			bl.Reset()
			bl.PrependComponent("libc.so.6")
			bl.PrependComponent("x86_64-linux-gnu")
			bl.PrependComponent("lib")
			bl.PrependComponent("usr")
			bl.PrependByte('/')
			sink += uint64(bl.Len())
		}
	})
}
