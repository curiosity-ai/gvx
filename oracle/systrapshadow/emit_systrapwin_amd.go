//go:build ignore

// This file is not part of the oracle build. oracle/golden_systrapwin.go
// copies it next to copies of the amd64 files of
// pkg/sentry/platform/systrap, renamed to package main.

package main

import (
	"bufio"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/arch/x86/x86asm"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/arch/fpu"
)

func main() {
	f, err := os.Create(filepath.Join(os.Args[1], "winamd.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	r := rand.New(rand.NewPCG(0x5157a, 0xa3d))
	emitSeg(w, r)
	emitCtx(w, r)
	emitXsave(w, r)
	emitRegs(w, r)
	emitArchHelpers(w, r)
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

func codeCorpus() []byte {
	ef, err := elf.Open(refPath("pkg", "sentry", "loader", "vdsodata", "vdso_amd64.so"))
	if err != nil {
		panic(err)
	}
	defer ef.Close()
	text, err := ef.Section(".text").Data()
	if err != nil {
		panic(err)
	}
	blob, err := os.ReadFile(refPath("pkg", "sentry", "platform", "systrap", "sysmsg", "sighandler.built-in.amd64.bin"))
	if err != nil {
		panic(err)
	}
	return append(append([]byte{}, text...), blob...)
}

// The guest memory model, shared with the C# test: a read fails on pages
// whose number is 3 mod 5, a write on pages whose number is 2 mod 7, and a
// byte reads as a hash of its address.
func memByte(a uint64) byte { return byte((a * 0x9E3779B97F4A7C15) >> 56) }

func memOK(a uint64, n int, mod, bad uint64) bool {
	for i := 0; i < n; i++ {
		if ((a+uint64(i))>>12)%mod == bad {
			return false
		}
	}
	return true
}

type memLog struct{ writes []string }

func (m *memLog) read(a uint64, buf []byte) bool {
	if !memOK(a, len(buf), 5, 3) {
		return false
	}
	for i := range buf {
		buf[i] = memByte(a + uint64(i))
	}
	return true
}

func (m *memLog) write(a uint64, buf []byte) bool {
	if !memOK(a, len(buf), 7, 2) {
		m.writes = append(m.writes, fmt.Sprintf("x%x", a))
		return false
	}
	m.writes = append(m.writes, fmt.Sprintf("%x:%x", a, buf))
	return true
}

func fmtRegs(regs *[16]uint64) string {
	var s []string
	for _, v := range regs {
		s = append(s, fmt.Sprintf("%x", v))
	}
	return strings.Join(s, ",")
}

func fmtOut(o segEmulOutcome) string {
	return fmt.Sprintf("o%di%df%da%xw%d", b2i(o.ok), b2i(o.illegal), b2i(o.fault), o.faultAddr, b2i(o.faultWrite))
}

func randReg(r *rand.Rand) uint64 {
	switch r.IntN(4) {
	case 0, 1:
		return 0x10000 + uint64(r.IntN(0x70000))
	case 2:
		return r.Uint64()
	}
	return uint64(r.IntN(64))
}

var segOps = [][]byte{
	{0x8b}, {0x89}, {0x8a}, {0x88}, {0x03}, {0x01}, {0x2b}, {0x29}, {0x23}, {0x21}, {0x0b}, {0x09}, {0x33}, {0x31},
	{0x3b}, {0x39}, {0x85}, {0x84}, {0x87}, {0x86}, {0x13}, {0x1b}, {0x0f, 0xb6}, {0x0f, 0xb7}, {0x0f, 0xbe},
	{0x0f, 0xbf}, {0x63}, {0x0f, 0xb1}, {0x0f, 0xb0}, {0xff}, {0xfe}, {0xf7}, {0xf6}, {0xc7}, {0xc6}, {0x81}, {0x83},
	{0x80}, {0xc1}, {0xd1}, {0xd3}, {0xc0}, {0x8d}, {0x0f, 0xaf}, {0x6b}, {0x69}, {0x0f, 0xa3}, {0x0f, 0xab},
	{0x0f, 0xb3}, {0x0f, 0xbb}, {0x0f, 0xba}, {0x0f, 0x44}, {0x0f, 0x4f}, {0x0f, 0x94}, {0x0f, 0x9c}, {0x50},
	{0x58}, {0x8f}, {0xc3}, {0xc2}, {0xe8}, {0xe9}, {0xeb}, {0x74}, {0x7f}, {0xe3}, {0x0f, 0x84}, {0x90},
	{0x0f, 0x10}, {0x0f, 0x11}, {0x66, 0x0f, 0x6f}, {0xf3, 0x0f, 0x7e}, {0xc5, 0xf9, 0x6f}, {0xc5, 0xfa, 0x7e},
	{0xc4, 0xe1, 0x79, 0x6f}, {0xdd}, {0xd9}, {0xdb}, {0x0f, 0xae}, {0xa4}, {0xab}, {0x0f, 0x05}, {0xcd},
	{0x0f, 0xc7}, {0x0f, 0xc1}, {0x87}, {0xf0, 0x0f, 0xb1}, {0x91},
}

// randSegInsn builds an instruction from prefixes, an opcode of segOps, a
// ModRM byte, and random displacement and immediate bytes.
func randSegInsn(r *rand.Rand) []byte {
	var b []byte
	for range r.IntN(3) {
		b = append(b, []byte{0x64, 0x65, 0x66, 0x67, 0xf0, 0x2e, 0x3e, 0xf3, 0xf2}[r.IntN(9)])
	}
	if r.IntN(3) != 0 {
		b = append(b, []byte{0x64, 0x65}[r.IntN(2)])
	}
	if r.IntN(2) == 0 {
		b = append(b, 0x40|byte(r.IntN(16)))
	}
	b = append(b, segOps[r.IntN(len(segOps))]...)
	mod := byte(r.IntN(4))
	if r.IntN(4) != 0 {
		mod = byte(r.IntN(3))
	}
	b = append(b, mod<<6|byte(r.IntN(64)))
	for range 1 + r.IntN(8) {
		b = append(b, byte(r.Uint32()))
	}
	return b
}

func emitSeg(w *bufio.Writer, r *rand.Rand) {
	corpus := codeCorpus()
	for i := range 4000 {
		var code []byte
		switch {
		case i < 1200:
			off := r.IntN(len(corpus) - 16)
			code = append([]byte{}, corpus[off:off+16]...)
		default:
			code = randSegInsn(r)
		}
		var regs [16]uint64
		for j := range regs {
			regs[j] = randReg(r)
		}
		eflags := uint32(r.Uint32()&0xfff) | 2
		pc := 0x400000 + uint64(r.IntN(0x10000))
		fs := uint64(r.IntN(0x40000)) &^ 7
		gs := uint64(r.IntN(0x40000)) &^ 7
		if r.IntN(8) == 0 {
			fs = r.Uint64()
		}
		seg := x86asm.FS
		segBase := fs
		if r.IntN(2) == 0 {
			seg, segBase = x86asm.GS, gs
		}
		fmt.Fprintf(w, "seg %x %x %x %x %d %x %s |", code, pc, fs, gs, b2i(seg == x86asm.GS), eflags, fmtRegs(&regs))

		r1, e1 := regs, eflags
		m1 := &memLog{}
		o1 := emulateSegMemInsn(code, seg, segBase, &r1, &e1, m1.read, m1.write)
		fmt.Fprintf(w, " %s %x %s W%s |", fmtOut(o1), e1, fmtRegs(&r1), strings.Join(m1.writes, ";"))

		r2, e2 := regs, eflags
		var next uint64
		m2 := &memLog{}
		o2 := emulateGuardedX86Insn(code, pc, fs, gs, &r2, &e2, &next, m2.read, m2.write)
		fmt.Fprintf(w, " %s %x %s n%x W%s |", fmtOut(o2), e2, fmtRegs(&r2), next, strings.Join(m2.writes, ";"))

		plan, ok := planGuardedScratchInsn(code, pc, fs, gs, &regs)
		fmt.Fprintf(w, " p%d:%x:%d:%d:%x", b2i(ok), plan.insn, b2i(plan.useScratch), plan.scratchReg, plan.effAddr)
		if inst, err := decodeX86(code); err == nil {
			fmt.Fprintf(w, " g%d:%d", guardedMemBytes(inst), b2i(isAtomicMemInsn(inst)))
		} else {
			fmt.Fprintf(w, " g-")
		}
		fmt.Fprintln(w)
	}
}

func randFill(r *rand.Rand, b []byte) {
	for i := range b {
		b[i] = byte(r.Uint32())
	}
}

func setRegs(r *rand.Rand, g *linux.PtraceRegs) {
	p := []*uint64{&g.R15, &g.R14, &g.R13, &g.R12, &g.Rbp, &g.Rbx, &g.R11, &g.R10, &g.R9, &g.R8, &g.Rax, &g.Rcx,
		&g.Rdx, &g.Rsi, &g.Rdi, &g.Orig_rax, &g.Rip, &g.Cs, &g.Eflags, &g.Rsp, &g.Ss, &g.Fs_base, &g.Gs_base,
		&g.Ds, &g.Es, &g.Fs, &g.Gs}
	for _, v := range p {
		*v = r.Uint64()
	}
}

func fmtPtrace(g *linux.PtraceRegs) string {
	return fmt.Sprintf("%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x",
		g.R15, g.R14, g.R13, g.R12, g.Rbp, g.Rbx, g.R11, g.R10, g.R9, g.R8, g.Rax, g.Rcx, g.Rdx, g.Rsi, g.Rdi,
		g.Orig_rax, g.Rip, g.Cs, g.Eflags, g.Rsp, g.Ss, g.Fs_base, g.Gs_base, g.Ds, g.Es, g.Fs, g.Gs)
}

var fpLens = []int{0, 100, 512, 520, 1664, 2688, 2696}

// newCtx returns a context with random registers and a random FP image of
// n bytes whose XSTATE_BV is bv.
func newCtx(r *rand.Rand, n int, bv uint64) *arch.Context64 {
	ac := &arch.Context64{}
	setRegs(r, &ac.StateData().Regs.PtraceRegs)
	fp := make([]byte, n)
	randFill(r, fp)
	if n >= xsaveHeaderOffset+8 {
		binary.LittleEndian.PutUint64(fp[xsaveHeaderOffset:], bv)
	}
	*ac.FloatingPointData() = fpu.State(fp)
	return ac
}

func emitCtx(w *bufio.Writer, r *rand.Rand) {
	for i := range 40 {
		n := fpLens[i%len(fpLens)]
		bv := r.Uint64() & 0xff
		ac := newCtx(r, n, bv)
		fp := i%3 != 0
		c := newHostContext()
		randFill(r, c.buf)
		pre := fmt.Sprintf("%x", c.buf)
		fmt.Fprintf(w, "ctx %d %x %d %s %x %s\n", n, bv, b2i(fp), fmtPtrace(&ac.StateData().Regs.PtraceRegs), []byte(*ac.FloatingPointData()), pre)
		c.loadFrom(ac, fp)
		fmt.Fprintf(w, "load %x %x %x %x %x %x %x\n", c.buf, c.pc(), c.sp(), c.gprFlags(), c.guestFlags(), c.fpFlags(), c.registerSum())
		c.setSingleStep(i%2 == 0)
		c.setPC(r.Uint64())
		c.setSP(r.Uint64())
		randFill(r, c.buf[ctxOffFlt:ctxOffFlt+512])
		ac2 := newCtx(r, n, r.Uint64()&0xff)
		fmt.Fprintf(w, "into %s %x %x\n", fmtPtrace(&ac2.StateData().Regs.PtraceRegs), []byte(*ac2.FloatingPointData()), c.buf)
		c.storeTo(ac2)
		c.storeFP(ac2)
		fmt.Fprintf(w, "store %s %x\n", fmtPtrace(&ac2.StateData().Regs.PtraceRegs), []byte(*ac2.FloatingPointData()))
	}
}

func emitXsave(w *bufio.Writer, r *rand.Rand) {
	for i := range 40 {
		n := fpLens[r.IntN(len(fpLens))]
		fp := make([]byte, n)
		randFill(r, fp)
		if n >= xsaveHeaderOffset+8 {
			binary.LittleEndian.PutUint64(fp[xsaveHeaderOffset:], r.Uint64()&0xff)
		}
		enabled := r.Uint64() & 0xff
		m := new(winSysmsg)
		randFill(r, m.Xsave[:])
		m.loadXsave(fp, enabled)
		fmt.Fprintf(w, "xload %x %x %x\n", fp, enabled, m.Xsave[:])
		randFill(r, m.Xsave[:])
		if i%2 == 0 {
			binary.LittleEndian.PutUint64(m.Xsave[xsaveHeaderOffset:], r.Uint64()&0xff)
		}
		n2 := fpLens[r.IntN(len(fpLens))]
		fp2 := make([]byte, n2)
		randFill(r, fp2)
		fmt.Fprintf(w, "xstore %x %x\n", m.Xsave[:], fp2)
		m.storeXsave(fp2)
		fmt.Fprintf(w, "xstored %x\n", fp2)
	}
}

func fmtWinRegs(x *winRegs) string {
	return fmt.Sprintf("%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x",
		x.Rax, x.Rcx, x.Rdx, x.Rbx, x.Rsp, x.Rbp, x.Rsi, x.Rdi, x.R8, x.R9, x.R10, x.R11, x.R12, x.R13, x.R14, x.R15,
		x.Rflags, x.FsBase, x.GsBase, x.GsMemBase)
}

func emitRegs(w *bufio.Writer, r *rand.Rand) {
	for i := range 30 {
		ac := newCtx(r, 0, 0)
		if i%3 == 0 {
			ac.StateData().Regs.Gs_base = 0
		}
		m := new(winSysmsg)
		fmt.Fprintf(w, "regs %s\n", fmtPtrace(&ac.StateData().Regs.PtraceRegs))
		m.Regs.loadFrom(ac)
		fmt.Fprintf(w, "rload %s\n", fmtWinRegs(&m.Regs))
		ac2 := newCtx(r, 0, 0)
		ret := r.Uint64()
		fmt.Fprintf(w, "rinto %s %x\n", fmtPtrace(&ac2.StateData().Regs.PtraceRegs), ret)
		m.Regs.storeTo(ac2, ret)
		fmt.Fprintf(w, "rstore %s\n", fmtPtrace(&ac2.StateData().Regs.PtraceRegs))
		site := r.Uint64()
		t := newWinTrap(site, &m.Regs)
		if i%2 == 0 {
			ac2.StateData().Regs.Rip = t.ret
		}
		fmt.Fprintf(w, "trap %x %x %x %d\n", site, t.site, t.ret, t.resumeState(ac2))
	}
}

func emitArchHelpers(w *bufio.Writer, r *rand.Rand) {
	page := make([]byte, codeSize)
	writeInternalCode(page)
	fmt.Fprintf(w, "internal %x %x\n", sha256.Sum256(page), page[:64])
	for _, s := range []int{0, 1, 5, 511} {
		fmt.Fprintf(w, "tramp %d %x %x\n", s, trampAddr(s), guardCodeAddr(s))
	}
	fmt.Fprintf(w, "layout %x %x %x %x %x %x %x %x %x %x\n", winBase, winLimit, internalSize, internalBase, lowBase, lowLimit, midBase, midLimit, hotSpotSize, codeSize)
	fmt.Fprintf(w, "slots %d %d %d %d %d %d %d %d %d\n", maxSlots, trampStride, fsRepairLimit, slotBase, slotStride, guardCodeBase, guardCodeStride, guardDataBase, guardDataStride)
	for _, g := range optionalWindows {
		fmt.Fprintf(w, "window %s %x %x\n", g.name, g.base, g.limit)
	}
	fmt.Fprintf(w, "taken %q\n", (&windowTakenError{window: windowMid, err: errStubDead}).Error())
	for i := range 40 {
		a := r.Uint64()
		switch i % 4 {
		case 0:
			a = internalBase + guardCodeBase + uint64(r.IntN(maxSlots*guardCodeStride+64)) - 32
		case 1:
			a = uint64(r.IntN(1 << 25))
		case 2:
			a = ^uint64(0) - uint64(r.IntN(1<<25))
		}
		fmt.Fprintf(w, "addr %x %d %d %d\n", a, b2i(inGuardCode(a)), b2i(nearZeroBase(a, 0x10000)), b2i(nearZeroBase(a, 1<<30)))
	}
	for range 60 {
		b := make([]byte, r.IntN(6))
		for i := range b {
			b[i] = []byte{0x64, 0x65, 0x66, 0x48, 0x41, 0xf0, 0x8b, 0x90, 0x2e}[r.IntN(9)]
		}
		fmt.Fprintf(w, "fspre %x %d\n", b, b2i(hasFSPrefix(b)))
	}
	for reg := uint8(0); reg < 17; reg++ {
		var g linux.PtraceRegs
		putArchGPR(&g, reg, 0x1000+uint64(reg))
		fmt.Fprintf(w, "gpr %d %s\n", reg, fmtPtrace(&g))
	}
	for range 40 {
		p := make([]byte, 4096)
		for i := range p {
			p[i] = 0x90
		}
		for range r.IntN(3) {
			p[r.IntN(len(p))] = []byte{0x05, 0x0f, 0xae, 0x65, 0xcd, 0x2e, 0x34, 0x11}[r.IntN(8)]
		}
		for range r.IntN(3) {
			o := []int{0, 3, 14, 15, 4080, 4081, 4095}[r.IntN(7)]
			p[o] = []byte{0x05, 0x0f, 0x34, 0xcd, 0x11}[r.IntN(5)]
		}
		off := uint32(r.IntN(4000))
		size := uint32(1 + r.IntN(64))
		fmt.Fprintf(w, "edge %x %d %d %d %d %d\n", sha256.Sum256(p), b2i(edgeHasPatchByte(p[:cleanEdgeLen])), b2i(cleanBoundarySafe(p)), off, size, b2i(slotSeamSafe(p, off, size)))
		fmt.Fprintf(w, "page %x\n", sparse(p))
	}
	for range 30 {
		a, n := r.Uint64()&0xffffff, r.Uint64()&0x3fff
		if r.IntN(2) == 0 {
			a &^= 0xfff
			n &^= 0xfff
		}
		err := checkAligned("map", a, n)
		s := "<nil>"
		if err != nil {
			s = err.Error()
		}
		fmt.Fprintf(w, "align %x %x %q %x %x\n", a, n, s, blockRound(a), absDiff(a, n))
	}
	for range 10 {
		site := r.Uint64()
		var regs winRegs
		t := newWinTrap(site, &regs)
		isl := r.Uint64() & 0xffffffffff
		fmt.Fprintf(w, "island %x %x %x %d %d\n", site, t.ret, isl, b2i(islandBaseSafe(site, isl)), b2i(islandBaseSafeForPage(site&^0xfff, isl)))
	}
	b := make([]byte, 40)
	initIslandBytes(b)
	fmt.Fprintf(w, "init %x %d %d\n", b, islandReach, islandMinOffset)
}

// sparse lists the non-NOP bytes of a page as offset:byte pairs.
func sparse(p []byte) []byte {
	var out []byte
	for i, v := range p {
		if v != 0x90 {
			out = binary.LittleEndian.AppendUint16(out, uint16(i))
			out = append(out, v)
		}
	}
	return out
}
