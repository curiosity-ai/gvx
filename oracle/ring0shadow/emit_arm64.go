//go:build ignore

// Emitter for the arm64 shadow build of pkg/ring0 (see golden_ring0.go). It
// compiles on the oracle host, so it prints constants and the layout of
// CPUArchState, not the whole CPU.

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"unsafe"
)

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	defer func() {
		w.Flush()
		f.Close()
	}()
	p := func(format string, v ...any) {
		fmt.Fprintf(w, format, v...)
		w.WriteByte('\n')
	}
	p("addr %d %d %d %d %d", VirtualAddressBits, PhysicalAddressBits, UserspaceSize, MaximumUserAddress, KernelStartAddress)
	p("psr %d %d %d %d %d", PsrFlagsClear, PsrModeMask, KernelFlagsSet, UserFlagsSet, _PSR_DAIF_MASK)
	p("vec %d %d %d %d %d %d %d", El0SyncSVC, El0SyncDa, El0ErrBounce, Syscall, PageFault, VirtualizationException, _NR_INTERRUPTS)
	var s CPUArchState
	p("arch %d %d %d %d %d %d %d %d %d %d %d %d", unsafe.Sizeof(s), unsafe.Offsetof(s.CPUArchRegisters), unsafe.Offsetof(s.errorCode),
		unsafe.Offsetof(s.errorType), unsafe.Offsetof(s.faultAddr), unsafe.Offsetof(s.el0Fp), unsafe.Offsetof(s.ttbr0Kvm),
		unsafe.Offsetof(s.ttbr0App), unsafe.Offsetof(s.vecCode), unsafe.Offsetof(s.appAddr), unsafe.Offsetof(s.lazyVFP),
		unsafe.Offsetof(s.appASID))
	r := rand.New(rand.NewPCG(1401, 3))
	for i := 0; i < 40; i++ {
		v := r.Uint64()
		if i%2 == 0 {
			v = []uint64{0, 0x0000ffffffffffff, 0x0001000000000000, 0xfffeffffffffffff, 0xffff000000000000, ^uint64(0)}[r.IntN(6)]
		}
		p("canon %d => %t", v, IsCanonical(v))
	}
}
