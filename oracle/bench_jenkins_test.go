package main

// Go side of the jenkins comparison. The C# twin lives in
// bench/Gvx.Benchmarks/SmallPkgBenchmarks.cs under the same name.

import (
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip/hash/jenkins"
)

func BenchmarkJenkins(b *testing.B) {
	buf := patternBytes(1500, 13)
	for _, n := range []int{16, 1500} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			in := buf[:n]
			b.SetBytes(int64(n))
			for b.Loop() {
				var s jenkins.Sum32
				s.Write(in)
				sink += uint64(s.Sum32())
			}
		})
	}
}
