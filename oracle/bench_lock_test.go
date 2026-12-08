package main

// Go side of the fsimpl/lock comparison. The C# twins live in
// bench/Gvx.Benchmarks/LockBench.cs under the same names. Each op runs 1024
// times per iteration.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/lock"
)

const lockBenchOps = 1024

func BenchmarkLock(b *testing.B) {
	ctx := context.Background()
	b.Run("WriteLockUnlock", func(b *testing.B) {
		var l lock.Locks
		r := lock.LockRange{Start: 0, End: 4096}
		for b.Loop() {
			for i := 0; i < lockBenchOps; i++ {
				if err := l.LockRegion(ctx, 1, 1, lock.WriteLock, r, false); err != nil {
					b.Fatal(err)
				}
				l.UnlockRegion(1, r)
			}
		}
	})
	b.Run("SharedReaders", func(b *testing.B) {
		var l lock.Locks
		// Four readers hold staggered ranges; a fifth locks and unlocks
		// across all of them.
		for u := 0; u < 4; u++ {
			r := lock.LockRange{Start: uint64(u) * 100, End: uint64(u)*100 + 250}
			if err := l.LockRegion(ctx, u, int32(u), lock.ReadLock, r, false); err != nil {
				b.Fatal(err)
			}
		}
		r := lock.LockRange{Start: 50, End: 400}
		for b.Loop() {
			for i := 0; i < lockBenchOps; i++ {
				if err := l.LockRegion(ctx, 9, 9, lock.ReadLock, r, false); err != nil {
					b.Fatal(err)
				}
				l.UnlockRegion(9, r)
			}
		}
	})
	b.Run("TestConflict", func(b *testing.B) {
		var l lock.Locks
		if err := l.LockRegion(ctx, 1, 1, lock.WriteLock, lock.LockRange{Start: 100, End: 200}, false); err != nil {
			b.Fatal(err)
		}
		r := lock.LockRange{Start: 0, End: lock.LockEOF}
		for b.Loop() {
			for i := 0; i < lockBenchOps; i++ {
				sink += uint64(l.TestRegion(ctx, 2, lock.ReadLock, r).PID)
			}
		}
	})
}
