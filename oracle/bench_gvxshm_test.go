package main

// Go side of the pkg/gvx/shm comparison. The C# twin lives in
// bench/Gvx.Benchmarks/GvxShmBench.cs under the same name. Each op runs
// 1024 times per iteration: the page fault path of an imported region
// (MapInternal, then IncRef and DecRef of the translated pages).

import (
	"syscall"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx/shm"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

func BenchmarkGvxShm(b *testing.B) {
	b.Run("MapInternalRefs", func(b *testing.B) {
		// MFD_ALLOW_SEALING, then F_ADD_SEALS with F_SEAL_SHRINK.
		fd, err := memutil.CreateMemFD("gvxshm-bench", 2)
		if err != nil {
			b.Fatal(err)
		}
		defer syscall.Close(fd)
		if err := syscall.Ftruncate(fd, 16*4096); err != nil {
			b.Fatal(err)
		}
		if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), 1033, 2); e != 0 {
			b.Fatal(e)
		}
		imp := shm.NewImporter(shm.Options{})
		r, err := imp.ImportFD(fd, 0, 16*4096, true)
		if err != nil {
			b.Fatal(err)
		}
		defer r.Release()
		var n uint64
		for b.Loop() {
			for i := 0; i < 1024; i++ {
				start := uint64(i&15) * 4096
				fr := memmap.FileRange{Start: start, End: start + 4096}
				bs, err := r.MapInternal(fr, hostarch.ReadWrite)
				if err != nil {
					b.Fatal(err)
				}
				r.IncRef(fr, 0)
				r.DecRef(fr)
				n += bs.NumBytes()
			}
		}
		sink += n
	})
}
