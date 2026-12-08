package main

// Go side of the arch and limits comparison. The C# twin lives in
// bench/Gvx.Benchmarks/ArchBench.cs under the same names.

import (
	"io"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/arch/fpu"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/usermem"
)

// archBenchCtx returns an amd64 context with a 512-byte FXSAVE state in a
// 64-byte aligned buffer large enough for the host XSAVE that Reset runs.
func archBenchCtx() *arch.Context64 {
	cpuid.Initialize()
	c := arch.New(arch.AMD64)
	buf := make([]byte, 16384+64)
	off := int((64 - uintptr(unsafe.Pointer(&buf[0]))%64) % 64)
	s := fpu.State(buf[off : off+16384])[:516]
	s.Reset()
	*c.FloatingPointData() = s
	for i := range 16 {
		c.Regs.R8 += uint64(i)
	}
	return c
}

func BenchmarkArch(b *testing.B) {
	b.Run("SignalSetupRestore", func(b *testing.B) {
		c := archBenchCtx()
		fs := cpuid.Static{}.ToFeatureSet()
		st := &arch.Stack{Arch: c, IO: &usermem.BytesIO{Bytes: make([]byte, 0x10000)}}
		act := linux.SigAction{Handler: 0x1000, Flags: linux.SA_RESTORER, Restorer: 0x2000}
		alt := linux.SignalStack{Flags: linux.SS_DISABLE}
		var info linux.SignalInfo
		info.Signo = 10
		b.ReportAllocs()
		for b.Loop() {
			st.Bottom = 0xf000
			c.Regs.Rsp = 0xf000
			if err := c.SignalSetup(st, &act, &info, &alt, 5, fs); err != nil {
				b.Fatal(err)
			}
			st.Bottom = hostarch.Addr(c.Regs.Rsp + 8)
			if _, _, err := c.SignalRestore(st, true, fs); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("PtraceGetRegs", func(b *testing.B) {
		c := archBenchCtx()
		b.ReportAllocs()
		for b.Loop() {
			if _, err := c.PtraceGetRegs(io.Discard); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("SyscallArgs", func(b *testing.B) {
		c := archBenchCtx()
		b.ReportAllocs()
		var sum uintptr
		for b.Loop() {
			c.Regs.Rdi++
			a := c.SyscallArgs()
			sum += a[0].Value + a[3].Value + c.SyscallNo()
		}
		_ = sum
	})
	b.Run("LimitsGet", func(b *testing.B) {
		ls, _ := limits.NewLinuxLimitSet()
		b.ReportAllocs()
		var sum uint64
		for b.Loop() {
			sum += ls.Get(limits.Stack).Cur + ls.GetCapped(limits.NumberOfFiles, 100)
		}
		_ = sum
	})
}
