package main

// Go side of the pkg/sentry/fsutil comparison. The C# twin lives in
// bench/Gvx.Benchmarks/SentryFsutilBench.cs under the same names.

import (
	"testing"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func BenchmarkSentryFsutil(b *testing.B) {
	const pg = hostarch.PageSize
	saved := usage.MemoryAccounting
	usage.MemoryAccounting = usage.NewMemoryLocked()
	defer func() { usage.MemoryAccounting = saved }()

	b.Run("DirtyCycle", func(b *testing.B) {
		var s fsutil.DirtySet
		for b.Loop() {
			for i := uint64(0); i < 2; i++ {
				s.MarkDirty(memmap.MappableRange{Start: i * 4 * pg, End: (i*4 + 2) * pg})
			}
			for i := uint64(0); i < 2; i++ {
				s.KeepDirty(memmap.MappableRange{Start: i * 4 * pg, End: (i*4 + 1) * pg})
				s.AllowClean(memmap.MappableRange{Start: i * 4 * pg, End: (i*4 + 1) * pg})
				s.MarkClean(memmap.MappableRange{Start: i * 4 * pg, End: (i*4 + 2) * pg})
			}
		}
	})
	b.Run("FrameRefCycle", func(b *testing.B) {
		var s fsutil.FrameRefSet
		for b.Loop() {
			for i := uint64(0); i < 2; i++ {
				s.IncRefAndAccount(memmap.FileRange{Start: i * 4 * pg, End: (i*4 + 2) * pg}, 1)
			}
			s.IncRefAndAccount(memmap.FileRange{Start: pg, End: 6 * pg}, 1)
			s.DecRefAndAccount(memmap.FileRange{Start: pg, End: 6 * pg})
			for i := uint64(0); i < 2; i++ {
				s.DecRefAndAccount(memmap.FileRange{Start: i * 4 * pg, End: (i*4 + 2) * pg})
			}
		}
	})
	b.Run("CachedMapInternal", func(b *testing.B) {
		fd, err := sfMemfd(uint64(hostarch.HugePageSize))
		if err != nil {
			b.Fatal(err)
		}
		defer unix.Close(fd)
		dfd, err := unix.Dup(fd)
		if err != nil {
			b.Fatal(err)
		}
		var f fsutil.MmapCachedFile
		f.SetFD(dfd)
		fr := memmap.FileRange{Start: pg, End: 3 * pg}
		f.IncRef(fr, 0)
		for b.Loop() {
			ims, err := f.MapInternal(fr, hostarch.Read)
			if err != nil {
				b.Fatal(err)
			}
			sink += ims.NumBytes()
		}
		f.MappableRelease()
		f.DecRef(fr)
	})
}
