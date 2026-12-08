package main

// Go side of the pkg/sentry/state/stateio comparison. The C# twins live in
// bench/Gvx.Benchmarks/StateioBench.cs under the same names. The readers
// read /dev/zero and the writers write /dev/null, so the stream never ends.

import (
	"syscall"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
)

func stateioBenchOpen(b *testing.B, path string, flags int) int32 {
	fd, err := syscall.Open(path, flags|syscall.O_CLOEXEC, 0)
	if err != nil {
		b.Fatal(err)
	}
	return int32(fd)
}

func BenchmarkStateio(b *testing.B) {
	buf := make([]byte, 64<<10)
	b.Run("BufReader64K", func(b *testing.B) {
		br, err := stateio.NewBufReader(stateio.NewFDReader(stateioBenchOpen(b, "/dev/zero", syscall.O_RDONLY), 256<<10, 1, 4), 1<<20)
		if err != nil {
			b.Fatal(err)
		}
		defer br.Close()
		b.SetBytes(int64(len(buf)))
		for b.Loop() {
			if _, err := br.Read(buf); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("BufWriter64K", func(b *testing.B) {
		bw, err := stateio.NewBufWriter(stateio.NewFDWriter(stateioBenchOpen(b, "/dev/null", syscall.O_WRONLY), 256<<10, 1, 4), 1<<20)
		if err != nil {
			b.Fatal(err)
		}
		defer bw.Close()
		b.SetBytes(int64(len(buf)))
		for b.Loop() {
			if _, err := bw.Write(buf); err != nil {
				b.Fatal(err)
			}
		}
	})
}
