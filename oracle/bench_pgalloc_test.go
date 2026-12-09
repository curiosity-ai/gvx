package main

// Go side of the pgalloc and futex comparisons. The C# twins live in
// bench/Gvx.Benchmarks/PgallocBench.cs under the same names.

import (
	"os"
	"testing"

	gctx "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/kernel/futex"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func BenchmarkPgalloc(b *testing.B) {
	fd, err := memutil.CreateMemFD("pgalloc-bench", 0)
	if err != nil {
		b.Fatal(err)
	}
	f, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "pgalloc-bench"), pgalloc.MemoryFileOpts{
		DelayedEviction:      pgalloc.DelayedEvictionManual,
		DisableIMAWorkAround: true,
		Accounting:           usage.NewMemoryLocked(),
	})
	if err != nil {
		b.Fatal(err)
	}
	defer f.Destroy()
	opts := pgalloc.AllocOpts{Kind: usage.Anonymous}
	b.Run("AllocateDecRef", func(b *testing.B) {
		for b.Loop() {
			fr, err := f.Allocate(4*hostarch.PageSize, opts)
			if err != nil {
				b.Fatal(err)
			}
			f.DecRef(fr)
		}
	})
	b.Run("IncRefDecRef", func(b *testing.B) {
		fr, err := f.Allocate(16*hostarch.PageSize, opts)
		if err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			f.IncRef(fr, 0)
			f.DecRef(fr)
		}
		f.DecRef(fr)
	})
	// One eviction round: mark a range, start the eviction goroutine, and
	// wait for it to call Evict.
	b.Run("EvictOne", func(b *testing.B) {
		u := &benchEvictUser{}
		for b.Loop() {
			f.MarkEvictable(u, pgalloc.EvictableRange{Start: 0, End: hostarch.PageSize})
			f.StartEvictions()
			f.WaitForEvictions()
		}
		if u.n == 0 {
			b.Fatal("no evictions")
		}
	})
}

type benchEvictUser struct{ n int }

func (u *benchEvictUser) Evict(ctx gctx.Context, er pgalloc.EvictableRange) { u.n++ }

func BenchmarkFutex(b *testing.B) {
	t := &fxTarget{Context: gctx.Background(), mem: map[hostarch.Addr]uint32{0x1000: 0}}
	m := futex.NewManager()
	w := futex.NewWaiter()
	b.Run("WakeOne", func(b *testing.B) {
		for b.Loop() {
			if err := m.WaitPrepare(w, t, 0x1000, true, 0, ^uint32(0)); err != nil {
				b.Fatal(err)
			}
			n, _ := m.Wake(t, 0x1000, true, ^uint32(0), 1)
			sink += uint64(n)
			m.WaitComplete(w, t)
		}
	})
}
