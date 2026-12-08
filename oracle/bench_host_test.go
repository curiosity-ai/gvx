package main

// Go side of the host I/O comparison (pkg/fd, pkg/rawfile, pkg/fdnotifier).
// The C# twins live in bench/Gvx.Benchmarks/HostBench.cs under the same
// names. Each op moves 64 bytes through a pipe or socketpair and back out.

import (
	"syscall"
	"testing"

	"z.gfire.dev/gvx/pkg/fd"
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
}
