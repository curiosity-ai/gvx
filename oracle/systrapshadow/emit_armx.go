//go:build ignore

// This file is not part of the oracle build. oracle/golden_systrap_shadow.go
// copies it next to copies of the arm64 cross-platform files of
// pkg/sentry/platform/systrap, renamed to package main and compiled on the
// amd64 host.

package main

import (
	"bufio"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"unsafe"
)

func main() {
	dir := os.Args[1]
	f, err := os.Create(filepath.Join(dir, "arm64.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	emitArm(w)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func refPath(parts ...string) string {
	wd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	return filepath.Join(append([]string{wd, "..", ".references"}, parts...)...)
}

func armCorpus() []byte {
	f, err := elf.Open(refPath("pkg", "sentry", "loader", "vdsodata", "vdso_arm64.so"))
	if err != nil {
		panic(err)
	}
	defer f.Close()
	text, err := f.Section(".text").Data()
	if err != nil {
		panic(err)
	}
	blob, err := os.ReadFile(refPath("pkg", "sentry", "platform", "systrap", "sysmsg", "sighandler.built-in.arm64.bin"))
	if err != nil {
		panic(err)
	}
	return append(append([]byte{}, text...), blob...)
}

func fmtSites(sites []patchSite) string {
	s := "s"
	for _, p := range sites {
		s += fmt.Sprintf(",%d:%d:%d:%x", p.Offset, p.Kind, p.Reg, p.Orig)
	}
	return s
}

func errStr(err error) string {
	if err == nil {
		return "ok"
	}
	return fmt.Sprintf("%q", err.Error())
}

func emitArm(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(11, 12))
	// Layout.
	var m winSysmsg
	fmt.Fprintf(w, "layout %d %d %d %d %d %d %d %d %d %d %d %d %d\n", unsafe.Sizeof(m), unsafe.Offsetof(m.Regs), unsafe.Offsetof(m.Scratch),
		unsafe.Offsetof(m.X18), unsafe.Offsetof(m.SleepHint), unsafe.Offsetof(m.Vec), unsafe.Offsetof(m.Fpsr), unsafe.Offsetof(m.Fpcr),
		unsafe.Sizeof(winSysmsgHeader{}), winArenaSize, winStubStackTop, winSpillMaxSize, winSiteReturn(0x1000))
	// Scan of real code and of random words.
	code := armCorpus()
	fmt.Fprintf(w, "corpus %d %s\n", len(code), fmtSites(scanARM64(code)))
	words := []uint32{arm64SVC0, arm64SVC0 | 5<<5, arm64MRSTPIDR | 3, arm64MSRTPIDR | 30, arm64MRSCTR | 7, arm64MRSTPIDRRO | 1, 0xd50b7a21, 0xd50b7e3f, 0x88007c00, 0xc8207c00, 0x48207c00}
	for i := 0; i < 400; i++ {
		words = append(words, r.Uint32())
	}
	for i := 0; i < 60; i++ {
		n := r.IntN(64)
		page := make([]byte, n)
		for j := 0; j+4 <= n; j += 4 {
			binary.LittleEndian.PutUint32(page[j:], words[r.IntN(len(words))])
		}
		fmt.Fprintf(w, "scan %x %s\n", page, fmtSites(scanARM64(page)))
	}
	for _, x := range words {
		fmt.Fprintf(w, "word %x %d %d\n", x, b2i(isDataCacheMaintenance(x)), b2i(isStoreExclusive(x)))
	}
	// Branches.
	for i := 0; i < 200; i++ {
		from := r.Uint64() >> uint(r.IntN(30)) &^ 3
		to := from + uint64(r.Int64N(1<<29)-1<<28)
		if r.IntN(8) == 0 {
			to |= 2
		}
		insn, err := encodeBranch(from, to)
		back, ok := decodeBranch(from, insn)
		_, okr := decodeBranch(from, r.Uint32())
		fmt.Fprintf(w, "branch %x %x %x %s %x %d %d\n", from, to, insn, errStr(err), back, b2i(ok), b2i(okr))
	}
	// Slots.
	for i := 0; i < 120; i++ {
		slotVA := uint64(0x40000000 + 16*r.IntN(1<<12))
		ret := slotVA + uint64(r.Int64N(1<<28)-1<<27)&^3
		if r.IntN(10) == 0 {
			ret += 1 << 28
		}
		spill := r.Uint64()
		reg := uint8(r.IntN(33))
		off := uint32(8 * r.IntN(0x1100))
		if r.IntN(10) == 0 {
			off |= 4
		}
		size := []int{64, 56, 40, 16, 8}[r.IntN(5)]
		var kind int
		mask := r.IntN(2) == 0
		buf := make([]byte, size)
		var err error
		switch kind = r.IntN(6); kind {
		case 0:
			err = encodeTrapSlot(buf, slotVA, ret, spill)
		case 1:
			err = encodeLoadSlot(buf, slotVA, ret, reg, off)
		case 2:
			err = encodeLoadSysmsgSlot(buf, slotVA, ret, reg, arm64MRSTPIDR, mask, off)
		case 3:
			err = encodeCTRSlot(buf, slotVA, ret, reg)
		case 4:
			err = encodeWinSlot(buf, slotVA, ret, spill)
		default:
			err = encodeWinTLSSlot(buf, slotVA, ret, reg)
		}
		fmt.Fprintf(w, "slot %d %d %d %x %x %x %d %x %s %x\n", kind, b2i(mask), size, slotVA, ret, spill, reg, off, errStr(err), buf)
	}
	for i := 0; i < 20; i++ {
		buf := make([]byte, 16)
		mask := i%2 == 0
		err := encodeLoadSysmsgSlot(buf, 0x40001000, 0x40002000, uint8(i), arm64MRSTPIDRRO, mask, uint32(8*i))
		fmt.Fprintf(w, "loadslot %d %d %s %x\n", i, b2i(mask), errStr(err), buf)
	}
	// System register reads.
	for op1 := uint32(0); op1 < 8; op1++ {
		for crn := uint32(0); crn < 16; crn += 1 {
			for crm := uint32(0); crm < 8; crm++ {
				for op2 := uint32(0); op2 < 8; op2 += 1 {
					insn := 0xd5380000 | op1<<16 | crn<<12 | crm<<8 | op2<<5 | uint32(r.IntN(31))
					if rt, val, ok := decodeARM64SysRegMRS(insn); ok {
						fmt.Fprintf(w, "mrs %x %d %x\n", insn, rt, val)
					}
				}
			}
		}
	}
	fmt.Fprintf(w, "mrsno %d\n", b2i(func() bool { _, _, ok := decodeARM64SysRegMRS(0xd4000001); return ok }()))
	ws := ctrWords(5)
	fmt.Fprintf(w, "ctr %x %x %d %d\n", ws[0], ws[1], slotSizeFor(siteMRS), slotSizeFor(siteSVC))
	// The spill routine.
	for _, o := range []spillOptions{{}, {noVector: true}, {alwaysRestore: true}} {
		c, err := buildSpillWith(o)
		fmt.Fprintf(w, "spill %d %d %s %d %x\n", b2i(o.noVector), b2i(o.alwaysRestore), errStr(err), c.coldExit(), c.code)
	}
	for _, n := range []int{0, 1, 7, 1000} {
		fmt.Fprintf(w, "probe %d %x\n", n, probeProgram(n))
	}
}
