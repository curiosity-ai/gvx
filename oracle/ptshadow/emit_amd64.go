//go:build ignore

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
)

// shadowForceLA57 replaces the host CPUID check of InitArch (see the rewrite
// in oracle/golden_pagetables.go), so 5-level tables run on any host.
var shadowForceLA57 bool

func ptEntries(p *PTEs) []PTE { return p[:] }

func ptDump(w *bufio.Writer, pt *PageTables) {
	levels := 4
	if pt.largeAddressesEnabled {
		levels = 5
	}
	ptDumpTable(w, pt.Allocator, pt.root[:], "", 0, levels, func(e *PTE) bool { return e.IsSuper() })
}

func ptRegs(w *bufio.Writer, t int, pt *PageTables, r *rand.Rand) {
	noFlush := r.IntN(2) == 0
	pcid := uint16(r.IntN(4096))
	if r.IntN(4) == 0 {
		pcid = 0
	}
	fmt.Fprintf(w, "cr3 %d %d %d = %#x\n", t, ptBool(noFlush), pcid, pt.CR3(noFlush, pcid))
}

// ptResetLayout restores the 4-level address constants that InitArch
// overwrites when it enables LA57.
func ptResetLayout() {
	lowerTop = 0x00007fffffffffff
	upperBottom = 0xffff800000000000
	pgdShift = 39
	pgdMask = 0x1ff << pgdShift
	pgdSize = 1 << pgdShift
}

func ptEmit(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(61, 62))
	huge := []uintptr{pmdSize, pudSize}

	fmt.Fprintln(w, "config 4level")
	ptResetLayout()
	la57Enabled = false
	ptRun(w, r, 24, 90, []ptRegion{
		{0, 1 << 32},
		{0x7fffc0000000, 1 << 30},
		{0xffff800000000000, 1 << 32},
		{0xffffffffc0000000, 1 << 30},
	}, huge, 0xffff800000000000)

	fmt.Fprintln(w, "config 5level")
	ptResetLayout()
	la57Enabled = true
	shadowForceLA57 = true
	ptRun(w, r, 14, 90, []ptRegion{
		{0, 1 << 32},
		{0x0000800000000000, 1 << 32},
		{0x00ffffffc0000000, 1 << 30},
		{0xff00000000000000, 1 << 32},
		{0xffffffffc0000000, 1 << 30},
	}, huge, 0xff00000000000000)
	shadowForceLA57 = false
	ptResetLayout()

	// PCIDs: assignments never run out here, since eviction picks a
	// random map entry in Go.
	fmt.Fprintln(w, "config pcids")
	la57Enabled = false
	a := newPtAllocator()
	for _, c := range [][2]uint16{{1, 4094}, {1, 4095}, {4095, 1}, {0, 0}} {
		fmt.Fprintf(w, "newpcids %d %d = %d\n", c[0], c[1], ptBool(NewPCIDs(c[0], c[1]) != nil))
	}
	p := NewPCIDs(3, 5)
	var tables []*PageTables
	for i := 0; i < 6; i++ {
		tables = append(tables, New(a))
	}
	assigned := map[int]bool{}
	for op := 0; op < 200; op++ {
		t := r.IntN(len(tables))
		if r.IntN(3) == 0 {
			p.Drop(tables[t])
			delete(assigned, t)
			fmt.Fprintf(w, "drop %d\n", t)
			continue
		}
		if !assigned[t] && len(assigned) == 5 {
			continue
		}
		pcid, flush := p.Assign(tables[t])
		assigned[t] = true
		fmt.Fprintf(w, "assign %d = %d %d\n", t, pcid, ptBool(flush))
	}
}
