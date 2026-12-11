package main

// Go side of the atomicbitops, sync, and sleep comparison. The C# twins live
// in bench/Gvx.Benchmarks/SyncBench.cs under the same names. Each op runs
// 1024 times per iteration so that loop overhead stays small.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/sleep"
	"z.gfire.dev/gvx/pkg/sync"
)

const syncBenchOps = 1024

func BenchmarkAtomicBitops(b *testing.B) {
	b.Run("Uint64Add", func(b *testing.B) {
		var v atomicbitops.Uint64
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				v.Add(3)
			}
		}
		sink += v.Load()
	})
	b.Run("Uint32CompareAndSwap", func(b *testing.B) {
		var v atomicbitops.Uint32
		for b.Loop() {
			for i := uint32(0); i < syncBenchOps; i++ {
				v.CompareAndSwap(i, i+1)
			}
			v.Store(0)
		}
		sink += uint64(v.Load())
	})
	b.Run("AndOrUint32", func(b *testing.B) {
		var v atomicbitops.Uint32
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				atomicbitops.OrUint32(&v, 1<<(i&31))
				atomicbitops.AndUint32(&v, ^uint32(1<<(i&31)))
			}
		}
		sink += uint64(v.Load())
	})
	b.Run("XorUint64", func(b *testing.B) {
		var v atomicbitops.Uint64
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				atomicbitops.XorUint64(&v, uint64(i))
			}
		}
		sink += v.Load()
	})
	b.Run("Float64Add", func(b *testing.B) {
		var v atomicbitops.Float64
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				v.Add(0.5)
			}
		}
		sink += uint64(v.Load())
	})
	b.Run("LoadStore", func(b *testing.B) {
		var v atomicbitops.Uint64
		var flag atomicbitops.Bool
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				v.Store(v.Load() + 1)
				flag.Store(!flag.Load())
			}
		}
		sink += v.Load()
	})
}

type benchPair struct{ a, b, c, d uint64 }

func BenchmarkSync(b *testing.B) {
	b.Run("SeqCountRead", func(b *testing.B) {
		var s sync.SeqCount
		n := 0
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				if s.ReadOk(s.BeginRead()) {
					n++
				}
			}
		}
		sink += uint64(n)
	})
	b.Run("SeqCountWrite", func(b *testing.B) {
		var s sync.SeqCount
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				s.BeginWrite()
				s.EndWrite()
			}
		}
	})
	b.Run("SeqAtomicLoad", func(b *testing.B) {
		// The same copy loop that seqatomic generates per type.
		var s sync.SeqCount
		v := benchPair{1, 2, 3, 4}
		var sum uint64
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				var got benchPair
				for {
					e := s.BeginRead()
					got = v
					if s.ReadOk(e) {
						break
					}
				}
				sum += got.d
			}
		}
		sink += sum
	})
	b.Run("GateEnterLeave", func(b *testing.B) {
		var g sync.Gate
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				if g.Enter() {
					g.Leave()
				}
			}
		}
	})
	b.Run("RWMutexRLock", func(b *testing.B) {
		var m sync.RWMutex
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				m.RLock()
				m.RUnlock()
			}
		}
	})
	b.Run("RWMutexLock", func(b *testing.B) {
		var m sync.RWMutex
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				m.Lock()
				m.Unlock()
			}
		}
	})
	b.Run("CrossGoroutineMutexLock", func(b *testing.B) {
		var m sync.CrossGoroutineMutex
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				m.Lock()
				m.Unlock()
			}
		}
	})
}

func BenchmarkSleep(b *testing.B) {
	b.Run("AssertNonWaiting", func(b *testing.B) {
		var s sleep.Sleeper
		var w sleep.Waker
		s.AddWaker(&w)
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				w.Assert()
			}
		}
		s.Done()
	})
	b.Run("AssertFetch", func(b *testing.B) {
		var s sleep.Sleeper
		var w1, w2 sleep.Waker
		s.AddWaker(&w1)
		s.AddWaker(&w2)
		for b.Loop() {
			for i := 0; i < syncBenchOps; i++ {
				w1.Assert()
				w2.Assert()
				s.Fetch(false)
				s.Fetch(false)
			}
		}
		s.Done()
	})
	b.Run("PingPong", func(b *testing.B) {
		// Two goroutines hand a token back and forth; one op is a round trip.
		var s1, s2 sleep.Sleeper
		var w1, w2, stop sleep.Waker
		s1.AddWaker(&w1)
		s2.AddWaker(&w2)
		s2.AddWaker(&stop)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for s2.Fetch(true) != &stop {
				w1.Assert()
			}
		}()
		for b.Loop() {
			s1.AssertAndFetch(&w2)
		}
		stop.Assert()
		<-done
		s1.Done()
		s2.Done()
	})
}
