package main

import (
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/usermem"
)

// BenchmarkUsermem measures the per-syscall argument copies: a path string
// and a four-range vector write. The C# twin is UsermemBench.
func BenchmarkUsermem(b *testing.B) {
	ctx := context.Background()
	buf := make([]byte, 4096)
	copy(buf[100:], "/usr/lib/x86_64-linux-gnu/libc.so.6\x00")
	uio := &usermem.BytesIO{Bytes: buf}
	b.Run("CopyStringIn", func(b *testing.B) {
		for b.Loop() {
			s, _ := usermem.CopyStringIn(ctx, uio, 100, 4096, usermem.IOOpts{})
			sink += uint64(len(s))
		}
	})
	ars := hostarch.AddrRangeSeqFromSlice([]hostarch.AddrRange{
		{Start: 0, End: 256}, {Start: 512, End: 1024}, {Start: 1024, End: 1100}, {Start: 2048, End: 4096},
	})
	src := make([]byte, 2048)
	b.Run("CopyOutVec", func(b *testing.B) {
		for b.Loop() {
			n, _ := usermem.CopyOutVec(ctx, uio, ars, src, usermem.IOOpts{})
			sink += uint64(n)
		}
	})
}
