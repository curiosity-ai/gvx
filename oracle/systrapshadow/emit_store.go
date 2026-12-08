//go:build ignore

// This file is not part of the oracle build. oracle/golden_systrap_shadow.go
// copies it next to a copy of substore_xplat_arm64.go of
// pkg/sentry/platform/systrap, whose register type the shadow replaces with
// storeFakeRegs so that it compiles on the amd64 host. Registers, vector
// state, and memory come from formulas of a printed seed, which the C#
// replay computes the same way.

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
)

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func storeRegsOf(seed uint64) (*storeFakeRegs, []byte) {
	var regs storeFakeRegs
	for i := range regs.Regs {
		regs.Regs[i] = seed*0x9E3779B97F4A7C15 ^ uint64(i)*0xBF58476D1CE4E5B9
		if (seed+uint64(i))%5 == 0 {
			regs.Regs[i] = 0x10000 + uint64(i)*0x100 + seed%0x40
		}
	}
	regs.Sp = 0x7fff0000 + seed%0x1000
	fp := make([]byte, 8+32*16)
	for j := range fp {
		fp[j] = byte(seed*31 + uint64(j)*7)
	}
	return &regs, fp
}

func memByte(addr uint64) byte { return byte(addr*13 + addr>>8) }

// fmtRegs lists the registers of r that differ from the initial registers of seed.
func fmtRegs(r *storeFakeRegs, seed uint64) string {
	init, _ := storeRegsOf(seed)
	var sb strings.Builder
	sb.WriteString("g")
	for i, v := range r.Regs {
		if v != init.Regs[i] {
			fmt.Fprintf(&sb, ",%d:%x", i, v)
		}
	}
	if r.Sp != init.Sp {
		fmt.Fprintf(&sb, ",sp:%x", r.Sp)
	}
	return sb.String()
}

// storeInsnWord returns a random word of one of the store classes.
func storeInsnWord(r *rand.Rand) uint32 {
	x := r.Uint32()
	templates := []struct{ mask, val uint32 }{
		{0x3f000000, 0x08000000}, {0x3fe00c00, 0x19000000}, {0x3a000000, 0x28000000},
		{0x3b000000, 0x39000000}, {0x3b200000, 0x38000000}, {0x3b200c00, 0x38200800},
		{0x3f200c00, 0x38200000}, {0x3fa07c00, 0x08a07c00}, {0xbfa07c00, 0x08207c00},
		{0xbf000000, 0x0c000000}, {0xbf000000, 0x0d000000}, {0xffffffe0, 0xd50b7420},
		{0xffffffe0, 0xd50b7a20}, {0xffffffe0, 0xd5087620},
	}
	t := templates[r.IntN(len(templates))]
	w := x&^t.mask | t.val
	if t.val == 0x0c000000 || t.val == 0x0d000000 {
		w &^= 1 << 31
		if r.IntN(2) == 0 {
			w &^= 1 << 22 // A store.
		}
	}
	return w
}

func main() {
	dir := os.Args[1]
	f, err := os.Create(filepath.Join(dir, "store_arm64.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	r := rand.New(rand.NewPCG(15, 16))
	for i := 0; i < 2500; i++ {
		insn := storeInsnWord(r)
		seed := r.Uint64() >> 32
		fmt.Fprintf(w, "insn %x %d", insn, seed)
		s, ok := decodeStore(insn)
		if ok {
			fmt.Fprintf(w, " d %d %d %d %d %d %d %d %d %d %d %d %d %d", s.base, s.rt, s.rt2, s.size, b2i(s.pair), b2i(s.vector), s.mode, s.imm, s.index, s.extend, s.shift, b2i(s.exclusive), s.status)
		} else {
			fmt.Fprint(w, " d-")
		}
		{
			nregs, selem, regBytes, esize, post, load, rn, rm, rt, ok := decodeSIMDStructMultiple(insn)
			if ok {
				fmt.Fprintf(w, " m %d %d %d %d %d %d %d %d %d", nregs, selem, regBytes, esize, b2i(post), b2i(load), rn, rm, rt)
			}
			selem2, esize2, index2, regBytes2, repl, post2, load2, rn2, rm2, rt2, ok2 := decodeSIMDStructSingle(insn)
			if ok2 {
				fmt.Fprintf(w, " s %d %d %d %d %d %d %d %d %d %d", selem2, esize2, index2, regBytes2, b2i(repl), b2i(post2), b2i(load2), rn2, rm2, rt2)
			}
		}
		regs, fp := storeRegsOf(seed)
		sr := storeRegs{regs: regs, fp: fp}
		var writes strings.Builder
		check := func(addr uint64, n int) bool { return (addr+uint64(n)+seed)%7 != 0 }
		stale := func(addr uint64, n int) bool { return (addr^seed)&16 != 0 }
		read := func(addr uint64, n int) []byte {
			b := make([]byte, n)
			for k := range b {
				b[k] = memByte(addr + uint64(k))
			}
			return b
		}
		write := func(addr uint64, b []byte) { fmt.Fprintf(&writes, ",%x:%x", addr, b) }
		var addr uint64
		if ok {
			addr, ok = s.execute(sr, check, stale, write)
			fmt.Fprintf(w, " x %d %x", b2i(ok), addr)
		} else {
			addr, ok = emulateAtomicOrCacheOp(insn, sr, check, read, write)
			fmt.Fprintf(w, " a %d %x", b2i(ok), addr)
		}
		fmt.Fprintf(w, " w%s r %s\n", writes.String(), fmtRegs(regs, seed))
	}
	for _, v := range []uint64{0, 1, 4, 9, 10, 15, 16, 0x14} {
		fmt.Fprintf(w, "dczid %x %d\n", v, computeDCZVABlockSize(v))
	}
	for _, v := range []uint32{0xd50b7420, 0xd5087620, 0xd50b7520, 0xd50b7e20, 0xd50b7f20, 0xd50b7421} {
		fmt.Fprintf(w, "cmo %x %d\n", v, b2i(isCacheMaintenanceByAddress(v)))
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
