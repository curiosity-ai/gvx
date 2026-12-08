package main

// Go side of the systrap Linux engine comparison. The C# twin lives in
// bench/Gvx.Benchmarks/SystrapEngineBench.cs under the same names.

import (
	"io"
	"testing"

	"golang.org/x/sys/unix"
	pkgcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap"
)

// BenchmarkSystrapEngine measures one guest system call round trip through
// Switch: getpid at 0x400000, trapped in the stub, handed to the Sentry
// through the shared context, and resumed by a sysmsg thread.
func BenchmarkSystrapEngine(b *testing.B) {
	b.Run("Switch", func(b *testing.B) {
		cpuid.Initialize()
		oldTarget := log.Log().Emitter
		log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
		defer log.SetTarget(oldTarget)
		p, err := systrap.New(platform.Options{})
		if err != nil {
			b.Skip("systrap: ", err)
		}
		fd, err := unix.MemfdCreate("systrap-bench", 0)
		if err != nil {
			b.Fatal(err)
		}
		defer unix.Close(fd)
		if err := unix.Ftruncate(fd, hostarch.PageSize); err != nil {
			b.Fatal(err)
		}
		// mov eax, 39; syscall
		if _, err := unix.Pwrite(fd, []byte{0xb8, 0x27, 0, 0, 0, 0x0f, 0x05}, 0); err != nil {
			b.Fatal(err)
		}
		as, err := p.NewAddressSpace(platform.AddressSpaceOptions{})
		if err != nil {
			b.Fatal(err)
		}
		defer as.Release()
		if err := as.MapFile(0x400000, &ptBenchFile{fd: fd}, memmap.FileRange{Start: 0, End: hostarch.PageSize}, hostarch.ReadExecute, false); err != nil {
			b.Fatal(err)
		}
		ctx := ptBenchCtx{pkgcontext.Background()}
		mm := &ptBenchMM{as: as}
		c := p.NewContext(ctx)
		defer c.Release()
		ac := arch.New(arch.Host)
		regs := &ac.StateData().Regs
		for b.Loop() {
			regs.Rip = 0x400000
			if _, _, err := c.Switch(ctx, mm, ac, 0); err != nil {
				b.Fatal(err)
			}
			sink += regs.Rax
		}
	})
}
