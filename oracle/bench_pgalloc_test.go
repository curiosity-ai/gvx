package main

// Go side of the pgalloc and futex comparisons. The C# twins live in
// bench/Gvx.Benchmarks/PgallocBench.cs under the same names.

import (
	"os"
	"sync/atomic"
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
	// Two goroutines hand a token back and forth through futex words, as
	// two tasks do with FUTEX_WAIT and FUTEX_WAKE. One op is 1024 round
	// trips; a waiter also selects on an interrupt channel, as Task.Block.
	b.Run("PingPong", func(b *testing.B) {
		pt := &fxPingTarget{Context: gctx.Background()}
		m := futex.NewManager()
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			w := futex.NewWaiter()
			for {
				if !fxPingWait(pt, m, w, 1, stop) {
					return
				}
				fxPingWake(pt, m, 0)
			}
		}()
		w := futex.NewWaiter()
		never := make(chan struct{})
		for b.Loop() {
			for i := 0; i < 1024; i++ {
				fxPingWake(pt, m, 1)
				fxPingWait(pt, m, w, 0, never)
			}
		}
		close(stop)
		fxPingWake(pt, m, 1)
		<-done
	})
}

// fxPingTarget holds two futex words, at 0x1000 and 0x2000, that both
// goroutines of the ping-pong benchmark use.
type fxPingTarget struct {
	gctx.Context
	words [2]atomic.Uint32
}

func (t *fxPingTarget) word(addr hostarch.Addr) *atomic.Uint32 { return &t.words[addr/0x1000-1] }

func (t *fxPingTarget) SwapUint32(addr hostarch.Addr, v uint32) (uint32, error) {
	return t.word(addr).Swap(v), nil
}

func (t *fxPingTarget) CompareAndSwapUint32(addr hostarch.Addr, old, v uint32) (uint32, error) {
	w := t.word(addr)
	for {
		prev := w.Load()
		if prev != old || w.CompareAndSwap(old, v) {
			return prev, nil
		}
	}
}

func (t *fxPingTarget) LoadUint32(addr hostarch.Addr) (uint32, error) {
	return t.word(addr).Load(), nil
}

func (t *fxPingTarget) GetSharedKey(addr hostarch.Addr) (futex.Key, error) {
	return futex.Key{Kind: futex.KindSharedPrivate, Offset: uint64(addr)}, nil
}

// fxPingWake sets word i and wakes its waiter.
func fxPingWake(t *fxPingTarget, m *futex.Manager, i int) {
	addr := hostarch.Addr(0x1000 * (i + 1))
	t.word(addr).Store(1)
	m.Wake(t, addr, true, ^uint32(0), 1)
}

// fxPingWait waits until word i is set and clears it. It returns false
// when stop fires first.
func fxPingWait(t *fxPingTarget, m *futex.Manager, w *futex.Waiter, i int, stop chan struct{}) bool {
	addr := hostarch.Addr(0x1000 * (i + 1))
	for t.word(addr).Load() == 0 {
		if err := m.WaitPrepare(w, t, addr, true, 0, ^uint32(0)); err != nil {
			continue
		}
		select {
		case <-w.C:
		case <-stop:
			m.WaitComplete(w, t)
			return false
		}
		m.WaitComplete(w, t)
	}
	t.word(addr).Store(0)
	return true
}
