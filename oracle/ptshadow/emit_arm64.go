//go:build ignore

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
)

func ptEntries(p *PTEs) []PTE {
	if activeGranule == granule64K {
		return p.as64K()[:]
	}
	return p[:]
}

func ptDump(w *bufio.Writer, pt *PageTables) {
	levels := 4
	if activeGranule == granule64K {
		levels = 3
	}
	leaf := func(e *PTE) bool { return e.IsSect() }
	fmt.Fprintln(w, "lower")
	ptDumpTable(w, pt.Allocator, ptEntries(pt.root), "", 0, levels, leaf)
	fmt.Fprintln(w, "upper")
	ptDumpTable(w, pt.Allocator, ptEntries(pt.archPageTables.root), "", 0, levels, leaf)
}

func ptRegs(w *bufio.Writer, t int, pt *PageTables, r *rand.Rand) {
	asid := uint16(r.IntN(1 << 16))
	fmt.Fprintf(w, "ttbr %d %d = %#x %#x\n", t, asid, pt.TTBR0_EL1(false, asid), pt.TTBR1_EL1(false, asid))
}

func ptEmit(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(63, 64))

	fmt.Fprintln(w, "config 4k")
	activeGranule, pteSize = granule4K, pteSize4K
	ptRun(w, r, 24, 90, []ptRegion{
		{0, 1 << 32},
		{0x0000ffffc0000000, 1 << 30},
		{0xffff000000000000, 1 << 32},
		{0xffffffffc0000000, 1 << 30},
	}, []uintptr{pmdSize4K, pudSize4K}, upperBottom)

	fmt.Fprintln(w, "config 64k")
	activeGranule, pteSize = granule64K, pteSize64K
	ptRun(w, r, 14, 90, []ptRegion{
		{0, 1 << 36},
		{0x0000fff000000000, 1 << 36},
		{0xffff000000000000, 1 << 36},
		{0xfffffff000000000, 1 << 36},
	}, []uintptr{pmdSize64K}, upperBottom)
}
