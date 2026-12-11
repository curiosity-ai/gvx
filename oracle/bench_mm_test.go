package main

// Go side of the mm comparison. The C# twin lives in
// bench/Gvx.Benchmarks/MmBench.cs under the same names. The memory manager
// runs on a memfd-backed MemoryFile and a platform whose address space does
// nothing.

import (
	"os"
	"reflect"
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/usermem"
)

// mmBenchPlatform is a platform whose address spaces ignore every call.
type mmBenchPlatform struct{ platform.Platform }

func (mmBenchPlatform) SupportsAddressSpaceIO() bool  { return false }
func (mmBenchPlatform) MapUnit() uint64               { return 0 }
func (mmBenchPlatform) MinUserAddress() hostarch.Addr { return 0x10000 }
func (mmBenchPlatform) MaxUserAddress() hostarch.Addr { return 0x7fffffff0000 }
func (mmBenchPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return mmBenchAS{}, nil
}

type mmBenchAS struct{ platform.NoAddressSpaceIO }

func (mmBenchAS) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}
func (mmBenchAS) Unmap(hostarch.Addr, uint64)                                    {}
func (mmBenchAS) Release()                                                       {}
func (mmBenchAS) PreFork()                                                       {}
func (mmBenchAS) PostFork()                                                      {}
func (mmBenchAS) PrepareForPtrace(context.Context, platform.MemoryManager) error { return nil }
func (mmBenchAS) UserModifiedGS(context.Context, platform.MemoryManager) error   { return nil }

// mmBenchSetup returns a memory manager with a 64-page private anonymous
// vma whose pages all have pmas.
func mmBenchSetup(b *testing.B) (*mm.MemoryManager, *ipcCtx, hostarch.Addr, func()) {
	fd, err := memutil.CreateMemFD("mm-bench", 0)
	if err != nil {
		b.Fatal(err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "mm-bench"), pgalloc.MemoryFileOpts{
		DelayedEviction:      pgalloc.DelayedEvictionManual,
		DisableIMAWorkAround: true,
		Accounting:           usage.NewMemoryLocked(),
	})
	if err != nil {
		b.Fatal(err)
	}
	ctx := sysvBenchCtx()
	ctx.extra = map[any]any{limits.CtxLimits: limits.NewLimitSet()}
	m, err := mm.NewMemoryManager(mmBenchPlatform{}, mf)
	if err != nil {
		b.Fatal(err)
	}
	mmField(m, "layout").Set(reflect.ValueOf(arch.MmapLayout{
		MinAddr:          0x10000,
		MaxAddr:          0x7fffffff0000,
		BottomUpBase:     0x2aaaaaaab000,
		TopDownBase:      0x7f0000000000,
		DefaultDirection: arch.MmapTopDown,
		MaxStackRand:     1,
	}))
	addr, err := m.MMap(ctx, memmap.MMapOpts{
		Length:   64 * hostarch.PageSize,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
		Private:  true,
	})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := m.EnsurePMAsExist(ctx, addr, 64*int64(hostarch.PageSize), usermem.IOOpts{}); err != nil {
		b.Fatal(err)
	}
	return m, ctx, addr, func() {
		m.DecUsers(ctx)
		mf.Destroy()
	}
}

func BenchmarkMm(b *testing.B) {
	b.Run("FaultExisting", func(b *testing.B) {
		m, ctx, addr, done := mmBenchSetup(b)
		defer done()
		for b.Loop() {
			for i := 0; i < 64; i++ {
				if err := m.HandleUserFault(ctx, addr+hostarch.Addr(i)*hostarch.PageSize, hostarch.Write, 0); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("CopyIn4K", func(b *testing.B) {
		m, ctx, addr, done := mmBenchSetup(b)
		defer done()
		buf := make([]byte, 4096)
		for b.Loop() {
			if _, err := m.CopyIn(ctx, addr+0x800, buf, usermem.IOOpts{}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("CopyOut4K", func(b *testing.B) {
		m, ctx, addr, done := mmBenchSetup(b)
		defer done()
		buf := make([]byte, 4096)
		for b.Loop() {
			if _, err := m.CopyOut(ctx, addr+0x800, buf, usermem.IOOpts{}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("MMapMUnmap", func(b *testing.B) {
		m, ctx, _, done := mmBenchSetup(b)
		defer done()
		// PROT_NONE: mmap does not populate, so the benchmark measures the
		// vma path rather than MemoryFile allocation and release.
		opts := memmap.MMapOpts{
			Length:   16 * hostarch.PageSize,
			Perms:    hostarch.NoAccess,
			MaxPerms: hostarch.AnyAccess,
			Private:  true,
		}
		for b.Loop() {
			addr, err := m.MMap(ctx, opts)
			if err != nil {
				b.Fatal(err)
			}
			if err := m.MUnmap(ctx, addr, opts.Length); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("MMapPopulateMUnmap", func(b *testing.B) {
		m, ctx, _, done := mmBenchSetup(b)
		defer done()
		// Populated read-write pages: mmap allocates from the MemoryFile and
		// munmap frees the pages to the releaser.
		opts := memmap.MMapOpts{
			Length:         16 * hostarch.PageSize,
			Perms:          hostarch.ReadWrite,
			MaxPerms:       hostarch.AnyAccess,
			Private:        true,
			PlatformEffect: memmap.PlatformEffectPopulate,
		}
		for b.Loop() {
			addr, err := m.MMap(ctx, opts)
			if err != nil {
				b.Fatal(err)
			}
			if err := m.MUnmap(ctx, addr, opts.Length); err != nil {
				b.Fatal(err)
			}
		}
	})
}
