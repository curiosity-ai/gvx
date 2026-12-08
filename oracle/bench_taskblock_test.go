package main

// Go side of the task block and wake comparison. The C# twin lives in
// bench/Gvx.Benchmarks/TaskBlockBench.cs under the same names.

import (
	"testing"
)

// taskBlockOps is the number of round trips per benchmark iteration.
const taskBlockOps = 1024

// taskBlockNotify sends on a one-slot channel without blocking, as
// futex.Waiter wakeups and waiter.ChannelEntry callbacks do.
func taskBlockNotify(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// BenchmarkTaskBlock measures the handoff that kernel.Task.Block performs:
// one goroutine signals the channel another goroutine blocks on, while the
// blocked side also selects on its interrupt channel. One op is a round trip.
func BenchmarkTaskBlock(b *testing.B) {
	b.Run("NotifyPingPong", func(b *testing.B) {
		ping := make(chan struct{}, 1)
		pong := make(chan struct{}, 1)
		intr1 := make(chan struct{}, 1)
		intr2 := make(chan struct{}, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case <-ping:
				case <-intr2:
					return
				}
				taskBlockNotify(pong)
			}
		}()
		for b.Loop() {
			for i := 0; i < taskBlockOps; i++ {
				taskBlockNotify(ping)
				select {
				case <-pong:
				case <-intr1:
				}
			}
		}
		taskBlockNotify(intr2)
		<-done
	})
}
