package main

// Go side of the ptrace platform comparison. The C# twin lives in
// bench/Gvx.Benchmarks/PtraceBench.cs under the same names.

import (
	"io"
	"testing"

	"golang.org/x/sys/unix"
	pkgcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/ptrace"
	"z.gfire.dev/gvx/pkg/sentry/platform/ptrace/stubfilter"
	"z.gfire.dev/gvx/pkg/usermem"
)

// ptBenchFile is a memmap.File over a memfd; the engine only calls DataFD.
type ptBenchFile struct {
	memmap.File
	fd int
}

func (f *ptBenchFile) DataFD(fr memmap.FileRange) (int, error) { return f.fd, nil }

type ptBenchMM struct {
	platform.MemoryManager
	as platform.AddressSpace
}

func (m *ptBenchMM) AddressSpace() platform.AddressSpace { return m.as }

func (m *ptBenchMM) CopyIn(pkgcontext.Context, hostarch.Addr, []byte, usermem.IOOpts) (int, error) {
	return 0, unix.EFAULT
}

type ptBenchCtx struct{ pkgcontext.Context }

func (c ptBenchCtx) Value(key any) any {
	if key == cpuid.CtxFeatureSet {
		return cpuid.HostFeatureSet()
	}
	return c.Context.Value(key)
}

// BenchmarkPtrace measures building the stub filter and one guest system
// call round trip through Switch: getpid at 0x400000, stopped by
// PTRACE_SYSEMU, with the register and floating point state copied both
// ways.
func BenchmarkPtrace(b *testing.B) {
	b.Run("StubfilterBuild", func(b *testing.B) {
		for b.Loop() {
			insns, _, err := stubfilter.Program(seccomp.KillThread).Build()
			if err != nil {
				b.Fatal(err)
			}
			sink += uint64(len(insns))
		}
	})
	b.Run("Switch", func(b *testing.B) {
		cpuid.Initialize()
		oldTarget := log.Log().Emitter
		log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
		p, err := ptrace.New()
		log.SetTarget(oldTarget)
		if err != nil {
			b.Skip("ptrace: ", err)
		}
		fd, err := unix.MemfdCreate("ptrace-bench", 0)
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
