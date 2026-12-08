package main

// Go side of the syncevent comparison. The C# twins live in
// bench/Gvx.Benchmarks/SynceventBench.cs under the same names. Each op runs
// 1024 times per iteration.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/syncevent"
)

const synceventBenchOps = 1024

type synceventBenchCallback struct{ n uint64 }

func (c *synceventBenchCallback) NotifyPending() { c.n++ }

func BenchmarkSyncevent(b *testing.B) {
	b.Run("Broadcast16", func(b *testing.B) {
		var br syncevent.Broadcaster
		cb := &synceventBenchCallback{}
		var rs [16]syncevent.Receiver
		for i := range rs {
			rs[i].Init(cb)
			br.SubscribeEvents(&rs[i], syncevent.Set(1)<<i|1<<16)
		}
		for b.Loop() {
			for i := 0; i < synceventBenchOps; i++ {
				br.Broadcast(syncevent.Set(1) << (i & 15))
				rs[i&15].Ack(syncevent.AllEvents)
			}
		}
		sink += cb.n
	})
	b.Run("SubscribeUnsubscribe", func(b *testing.B) {
		var br syncevent.Broadcaster
		cb := &synceventBenchCallback{}
		var rs [8]syncevent.Receiver
		for i := range rs {
			rs[i].Init(cb)
			br.SubscribeEvents(&rs[i], 1)
		}
		for b.Loop() {
			for i := 0; i < synceventBenchOps; i++ {
				br.UnsubscribeEvents(br.SubscribeEvents(&rs[i&7], 2))
			}
		}
		sink += cb.n
	})
	b.Run("WaiterNotifyWaitAndAck", func(b *testing.B) {
		var w syncevent.Waiter
		w.Init()
		var acc uint64
		for b.Loop() {
			for i := 0; i < synceventBenchOps; i++ {
				w.Notify(1)
				acc += uint64(w.WaitAndAckAll())
			}
		}
		sink += acc
	})
	b.Run("WaiterPingPong", func(b *testing.B) {
		var w1, w2 syncevent.Waiter
		w1.Init()
		w2.Init()
		done := make(chan struct{})
		go func() {
			for {
				if w2.WaitAndAckAll()&2 != 0 {
					close(done)
					return
				}
				w1.Notify(1)
			}
		}()
		for b.Loop() {
			for i := 0; i < synceventBenchOps; i++ {
				w2.Notify(1)
				w1.WaitAndAckAll()
			}
		}
		w2.Notify(2)
		<-done
	})
}
