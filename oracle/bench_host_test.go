package main

// Go side of the host I/O comparison (pkg/fd, pkg/rawfile, pkg/fdnotifier).
// The C# twins live in bench/Gvx.Benchmarks/HostBench.cs under the same
// names. Each op moves 64 bytes through a pipe or socketpair and back out.

import (
	"runtime"
	"syscall"
	"testing"

	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/fdnotifier"
	"z.gfire.dev/gvx/pkg/rawfile"
	"z.gfire.dev/gvx/pkg/waiter"
)

const hostBenchLen = 64

func hostBenchPipe(b *testing.B, flags int) (int, int) {
	var p [2]int
	if err := syscall.Pipe2(p[:], flags|syscall.O_CLOEXEC); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		syscall.Close(p[0])
		syscall.Close(p[1])
	})
	return p[0], p[1]
}

func BenchmarkHost(b *testing.B) {
	b.Run("FdPipeWriteRead", func(b *testing.B) {
		r, w := hostBenchPipe(b, 0)
		rf, wf := fd.NewReadWriter(r), fd.NewReadWriter(w)
		buf := make([]byte, hostBenchLen)
		for b.Loop() {
			if _, err := wf.Write(buf); err != nil {
				b.Fatal(err)
			}
			if _, err := rf.Read(buf); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("RawfileWriteBlockingRead", func(b *testing.B) {
		r, w := hostBenchPipe(b, syscall.O_NONBLOCK)
		buf := make([]byte, hostBenchLen)
		for b.Loop() {
			if e := rawfile.NonBlockingWrite(w, buf); e != 0 {
				b.Fatal(e)
			}
			if _, e := rawfile.BlockingRead(r, buf); e != 0 {
				b.Fatal(e)
			}
		}
	})
	// One byte in, one epoll wakeup through the notifier, one byte out. In
	// FdnotifierWakeup the waiting goroutine may run on any M; usually it
	// resumes on the notifier's M without a host thread wakeup. In
	// FdnotifierWakeupLockedThread it is locked to its own OS thread, so each
	// op wakes that thread, as a blocked .NET thread must be woken.
	for _, locked := range []bool{false, true} {
		name := "FdnotifierWakeup"
		if locked {
			name = "FdnotifierWakeupLockedThread"
		}
		b.Run(name, func(b *testing.B) {
			if locked {
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
			}
			r, w := hostBenchPipe(b, syscall.O_NONBLOCK)
			var q waiter.Queue
			e, ch := waiter.NewChannelEntry(waiter.EventIn)
			q.EventRegister(&e)
			if err := fdnotifier.AddFD(int32(r), &q); err != nil {
				b.Fatal(err)
			}
			defer fdnotifier.RemoveFD(int32(r))
			buf := make([]byte, 1)
			for b.Loop() {
				syscall.Write(w, buf)
				<-ch
				syscall.Read(r, buf)
			}
		})
	}
}
