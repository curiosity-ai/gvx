package main

// Go side of the shm comparison. The C# twin lives in
// bench/Gvx.Benchmarks/ShmBench.cs under the same name. Each op runs 1024
// times per iteration.

import (
	"os"
	"testing"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/kernel/shm"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func BenchmarkShm(b *testing.B) {
	b.Run("FindStatDecRef", func(b *testing.B) {
		fd, err := memutil.CreateMemFD("shm-bench", 0)
		if err != nil {
			b.Fatal(err)
		}
		mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "shm-bench"), pgalloc.MemoryFileOpts{
			DelayedEviction:      pgalloc.DelayedEvictionManual,
			DisableIMAWorkAround: true,
			Accounting:           usage.NewMemoryLocked(),
		})
		if err != nil {
			b.Fatal(err)
		}
		defer mf.Destroy()
		ctx := sysvBenchCtx()
		ctx.extra = map[any]any{pgalloc.CtxMemoryFile: mf, shm.CtxDeviceID: uint32(1)}
		reg := shm.NewRegistry(ctx.creds.UserNamespace)
		s, err := reg.FindOrCreate(ctx, 1, 5, 8192, 0o600, false, true, false)
		if err != nil {
			b.Fatal(err)
		}
		id := s.ID()
		var n uint64
		for b.Loop() {
			for i := 0; i < 1024; i++ {
				f := reg.FindByID(id)
				ds, err := f.IPCStat(ctx)
				if err != nil {
					b.Fatal(err)
				}
				ts, _ := f.Translate(ctx, memmap.MappableRange{Start: 0, End: 4096}, memmap.MappableRange{Start: 0, End: 8192}, hostarch.Read)
				n += ds.ShmSegsz + uint64(len(ts))
				f.DecRef(ctx)
			}
		}
		sink += n
		s.DecRef(ctx)
	})
}
