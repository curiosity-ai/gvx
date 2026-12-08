//go:build ignore

// This file is not part of the oracle build. It joins emit_amd.go in the
// amd64 shadow of pkg/sentry/platform/systrap and drives
// stubcode_amd64_xplat.go and the layout of winsysmsg_amd64_xplat.go.

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"unsafe"
)

func errS(err error) string {
	if err == nil {
		return "ok"
	}
	return fmt.Sprintf("%q", err.Error())
}

// insnPool returns the whole instructions of a linear sweep of code.
func insnPool(code []byte) [][]byte {
	var pool [][]byte
	for off := 0; off < len(code); {
		inst, err := decodeX86(code[off:])
		if err != nil || inst.Op == 0 || inst.Len == 0 || off+inst.Len > len(code) {
			off++
			continue
		}
		pool = append(pool, code[off:off+inst.Len])
		off += inst.Len
	}
	return pool
}

// synthPage joins random pool instructions and SYSCALL sequences.
func synthPage(r *rand.Rand, pool [][]byte, n int) []byte {
	var page []byte
	extra := [][]byte{
		{0x0f, 0x05}, {0xb8, 0x27, 0, 0, 0, 0x0f, 0x05}, {0xb8, 0x3c, 0, 0, 0, 0x0f, 0x05}, {0x0f, 0x05, 0xc3},
		{0x0f, 0x05, 0x48, 0x3d, 0x01, 0xf0, 0xff, 0xff}, {0x0f, 0x05, 0x74, 0x02, 0x90, 0x90}, {0x0f, 0x05, 0xeb, 0xfe},
		{0x0f, 0x05, 0x48, 0x8b, 0x05, 0x10, 0, 0, 0}, {0x66, 0x0f, 0x05}, {0x0f, 0x05, 0xe8, 0, 0, 0, 0},
		{0x48, 0x89, 0xc7, 0x0f, 0x05, 0x89, 0xc3, 0x5b}, {0x0f, 0x05, 0x75, 0xf0}, {0x0f, 0x05, 0x0f, 0x84, 1, 0, 0, 0},
	}
	for len(page) < n {
		if r.IntN(5) == 0 {
			page = append(page, extra[r.IntN(len(extra))]...)
		} else {
			page = append(page, pool[r.IntN(len(pool))]...)
		}
	}
	return page
}

func emitStub(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(13, 14))
	var m winSysmsg
	fmt.Fprintf(w, "layout %d %d %d %d %d %d %d %x %d\n", unsafe.Sizeof(m), unsafe.Offsetof(m.Regs), unsafe.Offsetof(m.SleepHint),
		unsafe.Offsetof(m.Xsave), winOffRflags, winOffGsMemBase, winRegOffset(15), uint32(winXsaveMask), winSiteReturn(0x1000))
	for _, o := range []spillOptions{{}, {noVector: true}, {alwaysRestore: true}} {
		c, err := buildSpillWith(o)
		fmt.Fprintf(w, "spill %d %d %s %d %x\n", b2i(o.noVector), b2i(o.alwaysRestore), errS(err), c.coldExit(), c.code)
	}
	for _, n := range []int{0, 1, 300, 1 << 20} {
		fmt.Fprintf(w, "probe %d %x\n", n, probeProgram(n))
	}
	code := codeCorpus()
	pool := insnPool(code)
	fmt.Fprintf(w, "pool %d\n", len(pool))
	// Classification of every pool instruction.
	for _, insn := range pool {
		inst, _ := decodeX86(insn)
		fmt.Fprintf(w, "class %x %d %d %d\n", insn, classifyReloc(inst, insn), classifyBranch(inst, insn), b2i(noReturnSyscallSetup(inst)))
	}
	// Relocation of random instruction runs.
	for i := 0; i < 300; i++ {
		n := 1 + r.IntN(4)
		var run []byte
		for j := 0; j < n; j++ {
			run = append(run, pool[r.IntN(len(pool))]...)
		}
		if r.IntN(10) == 0 {
			run = run[:len(run)-1]
		}
		orig := uint64(0x400000 + r.IntN(1<<20))
		nw := orig + uint64(r.Int64N(1<<33)-1<<32)
		br := r.IntN(2) == 0
		out, err := relocateInstructions(run, orig, nw, br)
		offs, ok := insnOffsets(run)
		fmt.Fprintf(w, "reloc %x %x %x %d %s %x %x %d\n", run, orig, nw, b2i(br), errS(err), out, offs, b2i(ok))
	}
	// Slots.
	for i := 0; i < 200; i++ {
		var run []byte
		for len(run) < 3+r.IntN(8) {
			run = append(run, pool[r.IntN(len(pool))]...)
		}
		if r.IntN(8) == 0 {
			run = run[:r.IntN(len(run))]
		}
		slotVA := uint64(0x7ffe0000 + 64*r.IntN(1<<10))
		site := slotVA + uint64(r.Int64N(1<<32)-1<<31)
		spill := r.Uint64()
		size := []int{64, 63, 48, 32, 31}[r.IntN(5)]
		buf := make([]byte, size)
		var err error
		kind := r.IntN(2)
		if kind == 0 {
			err = encodeWinSlot(buf, slotVA, site, spill, run)
		} else {
			err = encodeWinPreSlot(buf, slotVA, site, spill, run)
		}
		fmt.Fprintf(w, "slot %d %d %x %x %x %x %s %x\n", kind, size, slotVA, site, spill, run, errS(err), buf)
	}
	for i := 0; i < 150; i++ {
		slotVA := uint64(0x7ffe0000 + 32*r.IntN(1<<10))
		site := slotVA + uint64(r.Int64N(1<<32)-1<<31)
		size := []int{32, 31, 48, 47}[r.IntN(4)]
		siteLen := 4 + r.IntN(6)
		reg := uint8(r.IntN(16))
		wide, gs := r.IntN(2) == 0, r.IntN(2) == 0
		buf := make([]byte, size)
		err := encodeWinTLSBaseSlot(buf, slotVA, site, siteLen, reg, wide, gs)
		fmt.Fprintf(w, "tls %d %x %x %d %d %d %d %s %x\n", size, slotVA, site, siteLen, reg, b2i(wide), b2i(gs), errS(err), buf)
	}
	// GS MOV plans and slots.
	gsCodes := [][]byte{
		{0x65, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0}, {0x65, 0x8b, 0x0c, 0x25, 0x10, 0, 0, 0}, {0x65, 0x48, 0x89, 0x04, 0x25, 0x30, 0, 0, 0},
		{0x65, 0x4c, 0x8b, 0x3c, 0x25, 0xf8, 0xff, 0xff, 0xff}, {0x65, 0x48, 0x8b, 0x24, 0x25, 8, 0, 0, 0}, {0x65, 0x89, 0x04, 0x25, 0, 1, 0, 0},
		{0x65, 0x48, 0x8b, 0x00}, {0x65, 0x66, 0x8b, 0x04, 0x25, 0, 0, 0, 0}, {0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0},
		{0x65, 0x48, 0x8b, 0x05, 1, 0, 0, 0}, {0x65, 0x8a, 0x04, 0x25, 0, 0, 0, 0}, {0x65, 0x4d, 0x89, 0x2c, 0x25, 0x40, 0, 0, 0},
		{0x65, 0x48, 0x03, 0x04, 0x25, 0, 0, 0, 0}, {0x65, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0},
	}
	for i := 0; i < 40; i++ {
		b := []byte{0x65, 0x40 | byte(r.IntN(16)), 0x8b | byte(r.IntN(2))*0, byte(r.Uint32()), 0x25, byte(r.Uint32()), byte(r.Uint32()), 0, 0}
		if r.IntN(2) == 0 {
			b[2] = 0x89
		}
		b[3] = 0x04 | byte(r.IntN(8))<<3
		gsCodes = append(gsCodes, b)
	}
	for _, c := range gsCodes {
		p, ok := planGSMov(c)
		slotVA := uint64(0x7ffe0000 + 64*r.IntN(1<<10))
		site := slotVA + uint64(r.Int64N(1<<31)-1<<30)
		buf := make([]byte, 48)
		err := encodeWinGSMovSlot(buf, slotVA, site, len(c), p)
		fmt.Fprintf(w, "gsmov %x %d %d %d %d %d %d %x %x %s %x\n", c, b2i(ok), p.reg, p.scratch, b2i(p.wide), b2i(p.store), p.disp, slotVA, site, errS(err), buf)
	}
	// Jumps over sites.
	for i := 0; i < 200; i++ {
		page := make([]byte, 8+r.IntN(24))
		for j := range page {
			page[j] = byte(r.Uint32())
		}
		off := r.IntN(len(page)) - 2
		siteLen := 4 + r.IntN(4)
		siteVA := uint64(0x400000 + r.IntN(1<<20))
		slotVA := siteVA + uint64(r.Int64N(1<<32)-1<<31)
		if r.IntN(4) == 0 {
			// Displacements whose bytes form a kernel-entry pair.
			slotVA = siteVA + 5 + uint64(0x050f0000+uint32(r.IntN(1<<16)))
		}
		p := cloneB(page)
		err := patchJmpSite(p, off, siteLen, siteVA, slotVA)
		fmt.Fprintf(w, "jmp %x %d %d %x %x %s %s\n", page, off, siteLen, siteVA, slotVA, errS(err), fmtDiff(page, p))
	}
	for i := 0; i < 100; i++ {
		from := r.Uint64() >> uint(r.IntN(40))
		to := from + uint64(r.Int64N(1<<33)-1<<32)
		v, err := rel32(from, to)
		fmt.Fprintf(w, "rel32 %x %x %x %s\n", from, to, v, errS(err))
	}
	// The planner over synthetic pages and real code.
	planPage := func(before, page, after []byte) {
		p := newJmpPlanner(before, page, after)
		if r.IntN(3) == 0 {
			off := r.IntN(len(page))
			p.restartAt(off)
			fmt.Fprintf(w, "restart %d\n", off)
		}
		sites := scanAMD64(before, page, after)
		offs := []int{-1, len(page) - 3, len(page)}
		for _, s := range sites {
			offs = append(offs, s.Offset)
		}
		for j := 0; j < 4; j++ {
			offs = append(offs, r.IntN(len(page)))
		}
		for _, off := range offs {
			floor := r.IntN(max(off, 1))
			sp := p.planSite(off, floor)
			reloc, rej := p.plan(off)
			start, pre, ok := p.planBefore(off)
			siteLen := 5 + r.IntN(3)
			fmt.Fprintf(w, "site %d %d %d %d %x %d | %x %d | %d %x %d | %d %d %d\n", off, floor, sp.kind, sp.reject, sp.reloc, sp.start,
				reloc, rej, start, pre, b2i(ok), siteLen, b2i(p.canReplaceInPlace(off, siteLen)), b2i(hasPrefixBefore(before, page, max(off, 0))))
		}
	}
	for i := 0; i < 60; i++ {
		before := synthPage(r, pool, 64)
		page := synthPage(r, pool, 64+r.IntN(200))
		after := synthPage(r, pool, 16)
		fmt.Fprintf(w, "page %x %x %x\n", before, page, after)
		planPage(before, page, after)
	}
	for off := 0; off < len(code); off += 512 {
		end := min(off+512, len(code))
		fmt.Fprintf(w, "corpus %d %d %d %d\n", max(0, off-64), off, end, min(end+15, len(code)))
		planPage(code[max(0, off-64):off], code[off:end], code[end:min(end+15, len(code))])
	}
	ok, rej := planJmpPatch(nil, []byte{0x0f, 0x05, 0x48, 0x89, 0xc7, 0xc3}, nil, 0)
	fmt.Fprintf(w, "planjmp %x %d\n", ok, b2i(rej))
	for k := planOK; k < planRejects; k++ {
		fmt.Fprintf(w, "reject %d %s\n", k, k)
	}
	for _, k := range []planKind{planTrap, planPost, planPre} {
		fmt.Fprintf(w, "kind %d %s\n", k, k)
	}
}
