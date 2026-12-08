//go:build ignore

// This file is not part of the oracle build. oracle/golden_systrapwin.go
// copies it next to copies of the arm64 files of
// pkg/sentry/platform/systrap, renamed to package main and built on the
// amd64 oracle with a stand-in for the arm64 arch.Context64.

package main

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	f, err := os.Create(filepath.Join(os.Args[1], "winarm.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	r := rand.New(rand.NewPCG(0xa64, 0x5157a))
	emitArmCtx(w, r)
	emitArmRegs(w, r)
	emitArmHelpers(w, r)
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

func randFill(r *rand.Rand, b []byte) {
	for i := range b {
		b[i] = byte(r.Uint32())
	}
}

var armFPLens = []int{0, 100, 520, 528}

func newArmCtx(r *rand.Rand, n int) *systrapwinArmCtx {
	c := &systrapwinArmCtx{}
	for i := range c.st.Regs.Regs {
		c.st.Regs.Regs[i] = r.Uint64()
	}
	c.st.Regs.Sp, c.st.Regs.Pc, c.st.Regs.Pstate, c.st.Regs.TPIDR_EL0 = r.Uint64(), r.Uint64(), r.Uint64(), r.Uint64()
	c.st.OrigR0 = r.Uint64()
	c.st.fp = make([]byte, n)
	randFill(r, c.st.fp)
	return c
}

func fmtArm(c *systrapwinArmCtx) string {
	var s []string
	for _, v := range c.st.Regs.Regs {
		s = append(s, fmt.Sprintf("%x", v))
	}
	g := &c.st.Regs
	s = append(s, fmt.Sprintf("%x", g.Sp), fmt.Sprintf("%x", g.Pc), fmt.Sprintf("%x", g.Pstate), fmt.Sprintf("%x", g.TPIDR_EL0), fmt.Sprintf("%x", c.st.OrigR0))
	return strings.Join(s, ",") + " " + fmt.Sprintf("%x", c.st.fp)
}

func emitArmCtx(w *bufio.Writer, r *rand.Rand) {
	for i := range 30 {
		n := armFPLens[i%len(armFPLens)]
		ac := newArmCtx(r, n)
		fp := i%3 != 0
		c := newHostContext()
		randFill(r, c.buf)
		fmt.Fprintf(w, "actx %d %d %s %x\n", n, b2i(fp), fmtArm(ac), c.buf)
		c.loadFrom(ac, fp)
		fmt.Fprintf(w, "aload %x %x %x %x %x %x %x\n", c.buf, c.pc(), c.sp(), c.gprFlags(), c.guestFlags(), c.fpFlags(), c.reg(i%31))
		c.setSingleStep(i%2 == 0)
		c.setReg(r.IntN(31), r.Uint64())
		c.setPC(r.Uint64())
		randFill(r, c.buf[ctxOffV:ctxOffFpsr+4])
		ac2 := newArmCtx(r, n)
		fmt.Fprintf(w, "ainto %s %x\n", fmtArm(ac2), c.buf)
		c.storeTo(ac2)
		c.storeFP(ac2)
		fmt.Fprintf(w, "astore %s\n", fmtArm(ac2))
	}
}

func fmtWinArm(m *winSysmsg) string {
	var s []string
	for _, v := range m.Regs.X {
		s = append(s, fmt.Sprintf("%x", v))
	}
	s = append(s, fmt.Sprintf("%x", m.Regs.SP), fmt.Sprintf("%x", m.Regs.NZCV))
	return strings.Join(s, ",") + fmt.Sprintf(" %x %x %x %d", m.Vec[:], m.Fpsr, m.Fpcr, m.FPDirty)
}

func emitArmRegs(w *bufio.Writer, r *rand.Rand) {
	for i := range 30 {
		n := armFPLens[i%len(armFPLens)]
		ac := newArmCtx(r, n)
		m := new(winSysmsg)
		randFill(r, m.Vec[:])
		m.Fpsr, m.Fpcr = r.Uint64(), r.Uint64()
		fmt.Fprintf(w, "aregs %s %s\n", fmtArm(ac), fmtWinArm(m))
		m.Regs.loadFrom(ac)
		m.loadVector(ac)
		fmt.Fprintf(w, "arload %s\n", fmtWinArm(m))
		randFill(r, m.Vec[:])
		m.Fpsr, m.Fpcr = r.Uint64(), r.Uint64()
		ac2 := newArmCtx(r, n)
		ret := r.Uint64()
		fmt.Fprintf(w, "arinto %s %s %x\n", fmtArm(ac2), fmtWinArm(m), ret)
		m.Regs.storeTo(ac2, ret)
		m.storeVector(ac2)
		fmt.Fprintf(w, "arstore %s\n", fmtArm(ac2))
		site := r.Uint64()
		t := newWinTrap(site, &m.Regs)
		switch i % 3 {
		case 0:
			ac2.st.Regs.Pc = t.ret
		case 1:
			ac2.st.Regs.Pc, ac2.st.Regs.Sp = t.ret, t.sp
		}
		fmt.Fprintf(w, "atrap %x %x %x %x %d\n", site, t.site, t.ret, t.sp, t.resumeState(ac2))
	}
}

func emitArmHelpers(w *bufio.Writer, r *rand.Rand) {
	page := make([]byte, codeSize)
	writeInternalCode(page)
	fmt.Fprintf(w, "ainternal %x %x\n", sha256.Sum256(page), page[:16])
	for _, imm := range []uint32{brkSyscall, brkCTR, brkSetTLS, brkMSRTLS, brkMRSTLS, 0xfff, 0} {
		fmt.Fprintf(w, "brk %x %x\n", imm, brkWord(imm))
	}
	fmt.Fprintf(w, "aconst %x %x %d %x %x\n", arm64BRK, arm64ICIVAU, fetchWindow, internalBase, winSiteLen)
	for range 10 {
		a, b := r.Uint64(), r.Uint64()
		fmt.Fprintf(w, "aisland %x %x %d %d %d\n", a, b, b2i(islandBaseSafe(a, b)), b2i(islandBaseSafeForPage(a, b)), b2i(slotSeamSafe(nil, 0, 0)))
	}
	b := []byte{1, 2, 3}
	initIslandBytes(b)
	fmt.Fprintf(w, "ainit %x\n", b)
}
