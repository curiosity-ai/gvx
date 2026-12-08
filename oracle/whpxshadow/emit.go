//go:build ignore

// This file is not part of the oracle build. oracle/golden_whpx.go runs it
// with the portable files of .references/pkg/sentry/platform/whpx and
// vcpu_amd64.go (see runOSShadow) on Linux.
//
// Part one prints the pure logic with seeded inputs. Every line carries its
// inputs, so the C# replay (tests/Gvx.Tests/WhpxGoldenTests.cs) needs no
// random source. Part two runs engine scenarios over emBE, a scripted
// backend that emulates the stub at the level of the CommPage, and prints
// every backend call and every Switch result. Host addresses print as
// h<n>+<off> for allocHost memory and x<n>+<off> for scenario memory, in
// allocation order.

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

// The dropped host probes return fixed values.
func hostCPUPABits() uint32                { return emCPUPABits }
func hostSupportsFSGSBase() bool           { return emHostFSGS }
func hostVectorState() (*xsaveLayout, int) { panic("whpx emitter: no host vector state") }

var (
	emCPUPABits uint32 = 46
	emHostFSGS         = true
)

// readHostCounter replaces counter_amd64.s; scenarios set Options.hostCounter.
func readHostCounter() uint64 { panic("whpx emitter: no host counter") }

// newBackend replaces backend_other.go.
func newBackend() (backend, error) {
	return nil, fmt.Errorf("%w: the host is not Windows", ErrUnsupported)
}

var emOut *bufio.Writer

func p(format string, a ...any) { fmt.Fprintf(emOut, format+"\n", a...) }

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	emOut = bufio.NewWriter(f)
	r := rand.New(rand.NewPCG(2026, 12))
	emLogic(r)
	emEngine()
	if err := emOut.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

func emSha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func emErr(err error) string {
	if err == nil {
		return "nil"
	}
	return fmt.Sprintf("%q", err.Error())
}

func emAccess(at hostarch.AccessType) string {
	s := []byte("---")
	if at.Read {
		s[0] = 'r'
	}
	if at.Write {
		s[1] = 'w'
	}
	if at.Execute {
		s[2] = 'x'
	}
	return string(s)
}

func emBool(b bool) int {
	if b {
		return 1
	}
	return 0
}

// emFill writes the pattern byte(a + i*b) into buf.
func emFill(buf []byte, a, b byte) {
	for i := range buf {
		buf[i] = a + byte(i)*b
	}
}

func emPanic(fn func() string) (s string) {
	defer func() {
		if x := recover(); x != nil {
			s = fmt.Sprintf("panic %q", fmt.Sprint(x))
		}
	}()
	return fn()
}

func emTrap(t trap, err error) string {
	if err != nil {
		return "err " + emErr(err)
	}
	return fmt.Sprintf("%d %d %d %#x %s %d", t.kind, t.signo, t.code, t.addr, emAccess(t.access), emBool(t.hasAddr))
}

func emExit(e exitInfo, err error) string {
	if err != nil {
		return "err " + emErr(err)
	}
	return fmt.Sprintf("%d %#x %#x %d %#x %#x %d %d %d %d %#x %q %d%d", e.kind, e.reason, e.pc, e.cpl, e.gpa, e.gva,
		emBool(e.gvaValid), emBool(e.gpaUnmapped), emBool(e.write), emBool(e.execute), e.cpsr, e.String(),
		emBool(e.inKernel(false)), emBool(e.inKernel(true)))
}

// emLayouts are XSAVE layouts in the shape of CPUID leaf 0xD.
var emLayouts = map[string]map[int]xsaveArea{
	"intel": {
		2: {size: 256, offset: 576}, 3: {size: 64, offset: 960}, 4: {size: 64, offset: 1024},
		5: {size: 64, offset: 1088}, 6: {size: 512, offset: 1152}, 7: {size: 1024, offset: 1664},
		8: {size: 8, supervisor: true}, 9: {size: 8, offset: 2688}, 11: {size: 16, supervisor: true},
		12: {size: 24, supervisor: true}, 14: {size: 8, supervisor: true, align64: true},
	},
	"amd": {
		2: {size: 256, offset: 576}, 9: {size: 8, offset: 832}, 11: {size: 16, supervisor: true},
		12: {size: 24, supervisor: true},
	},
	"odd": {
		2: {size: 256, offset: 576, align64: true}, 5: {size: 64, offset: 1088, align64: true},
		6: {size: 512, offset: 1152}, 7: {size: 1024, offset: 1664, supervisor: true},
	},
}

func emLayout(name string) *xsaveLayout {
	var l xsaveLayout
	for i, a := range emLayouts[name] {
		l[i] = a
	}
	return &l
}

func emLogic(r *rand.Rand) {
	// Stub pages.
	for _, base := range []uint64{kernelBaseX64, 0xFFFF800000000000} {
		for _, fsgs := range []bool{false, true} {
			s, err := buildX64StubsWithOptions(base, fsgs)
			if err != nil {
				p("x64stubs %#x %d err %s", base, emBool(fsgs), emErr(err))
				continue
			}
			p("x64stubs %#x %d %s %s %d %d %d %d %d %d %d %d %d %d %d %d %d", base, emBool(fsgs), emSha(s.Code), emSha(s.Sys),
				s.Entry, s.EntryEnd, s.Reload, s.ReloadEnd, s.Common, s.CommonEnd, s.ExcStubs, s.ExcJump, s.ExcJumpEnd,
				s.ProbeHalt, s.HltSyscall, s.HltException, s.HltKernel)
		}
	}
	a64, _ := buildA64Stubs()
	p("a64stubs %s %d %d %d %d %d", emSha(a64.Code), a64.Vectors, a64.Common, a64.Exit, a64.Reload, a64.ReloadEnd)
	for _, va := range []uint64{newKernelLayout(false).comm(0), newKernelLayout(false).comm(5)} {
		page := make([]byte, pageSize)
		x64InitTSS(overlayCommPage(page), va)
		p("tss %#x %s", va, hex.EncodeToString(page[commTSSOff:commTSSOff+commTSSSize]))
	}
	for _, arm := range []bool{false, true} {
		l := newKernelLayout(arm)
		p("layout %d %#x %#x %#x %#x %#x", emBool(arm), l.base, l.code(), l.sys(), l.comm(0), l.comm(63))
	}
	p("commsize %d", commPageSize)
	for _, bits := range []uint32{0, 32, 36, 37, 40, 48} {
		p("tcr %d %#x", bits, a64TCRForBits(bits))
	}

	// Exit contexts.
	x64Reasons := []uint32{x64ExitHalt, x64ExitCanceled, x64ExitMemoryAccess, x64ExitIoPortAccess, x64ExitUnrecoverable, x64ExitMsrAccess, x64ExitException}
	for i := 0; i < 120; i++ {
		buf := make([]byte, exitCtxSizeX64)
		for j := 4; j < 96; j++ {
			buf[j] = byte(r.Uint32())
		}
		reason := x64Reasons[r.IntN(len(x64Reasons))]
		if r.IntN(8) == 0 {
			reason = r.Uint32()
		}
		binary.LittleEndian.PutUint32(buf, reason)
		n := len(buf)
		if i == 0 {
			n--
		}
		e, err := decodeExitX64(buf[:n])
		p("ex64 %s %d %s", hex.EncodeToString(buf[:96]), n, emExit(e, err))
	}
	a64Reasons := []uint32{a64ExitCanceled, a64ExitUnmappedGpa, a64ExitGpaIntercept, a64ExitUnrecoverable, a64ExitInvalidVpRegister, a64ExitSynicSint}
	for i := 0; i < 120; i++ {
		buf := make([]byte, exitCtxSizeA64)
		for j := 4; j < 80; j++ {
			buf[j] = byte(r.Uint32())
		}
		buf[a64ExitOffHdrAccess] = byte(r.IntN(4))
		reason := a64Reasons[r.IntN(len(a64Reasons))]
		if r.IntN(8) == 0 {
			reason = r.Uint32()
		}
		binary.LittleEndian.PutUint32(buf, reason)
		n := len(buf)
		if i == 0 {
			n--
		}
		e, err := decodeExitA64(buf[:n])
		p("exa64 %s %d %s", hex.EncodeToString(buf[:80]), n, emExit(e, err))
	}

	// Trap classification.
	for v := uint64(0); v < 36; v++ {
		for k := 0; k < 3; k++ {
			errCode, cr2, rip := r.Uint64()&0x1f, r.Uint64(), r.Uint64()
			t, err := classifyX86(v, errCode, cr2, rip)
			p("cx86 %d %#x %#x %#x %s", v, errCode, cr2, rip, emTrap(t, err))
		}
	}
	ecs := []uint64{0x15, 0x01, 0x18, 0x20, 0x24, 0x22, 0x26, 0x2C, 0x3C, 0x32, 0x33, 0x30, 0x31, 0x34, 0x35, 0x00, 0x0E}
	for i := 0; i < 160; i++ {
		slot := []uint64{8, 8, 8, 8, 11, 0, 4, 9}[r.IntN(8)]
		ec := ecs[r.IntN(len(ecs))]
		if r.IntN(10) == 0 {
			ec = r.Uint64() & 0x3f
		}
		esr := ec<<26 | r.Uint64()&0x1ffffff
		far := r.Uint64()
		if r.IntN(2) == 0 {
			far &= 0x0000ffffffffffff
		}
		pc, sp := r.Uint64()&0xffffffffffff, r.Uint64()&0xffffffffffff
		t, err := classifyA64(slot, esr, far, pc, sp)
		p("ca64 %d %#x %#x %#x %#x %s", slot, esr, far, pc, sp, emTrap(t, err))
	}
	sysregs := []uint32{0, 5, 6, 0x20, 0x21, 0x28, 0x30, 0x31, 0x38, 0x39, 0x3a, 0x1801, 0x1807, 0x1f01, 0x1f02, 0x3fff}
	for i := 0; i < 60; i++ {
		page := make([]byte, pageSize)
		comm := overlayCommPage(page)
		comm.Vector = []uint64{8, 8, 8, 4}[r.IntN(4)]
		key := sysregs[r.IntN(len(sysregs))]
		op0, op1, crn, crm, op2 := key>>14, (key>>11)&7, (key>>7)&15, (key>>3)&15, key&7
		rt := uint64(r.IntN(32))
		read := uint64(emBool(r.IntN(4) != 0))
		ec := uint64(0x18)
		if r.IntN(6) == 0 {
			ec = 0x15
		}
		esr := ec<<26 | uint64(op0)<<20 | uint64(op2)<<17 | uint64(op1)<<14 | uint64(crn)<<10 | rt<<5 | uint64(crm)<<1 | read
		comm.ESR = esr
		ids := hvcommon.DefaultIDRegisters()
		ok := emulateA64SysReg(comm, &ids)
		var val uint64
		if rt < 31 {
			val = comm.Regs[rt]
		}
		p("emu %d %#x %d %#x", comm.Vector, esr, emBool(ok), val)
	}

	// Vector state.
	names := []string{"amd", "intel", "odd"}
	for _, n := range names {
		var parts []string
		var idx []int
		for i := range emLayouts[n] {
			idx = append(idx, i)
		}
		sort.Ints(idx)
		for _, i := range idx {
			a := emLayouts[n][i]
			parts = append(parts, fmt.Sprintf("%d:%d:%d:%d:%d", i, a.size, a.offset, emBool(a.align64), emBool(a.supervisor)))
		}
		p("xlayout %s %s", n, strings.Join(parts, ","))
	}
	caps := []uint64{0, xsaveFeatXsave, xsaveFeatXsave | xsaveFeatAvx, xsaveFeatXsave | xsaveFeatAvx | xsaveFeatAvx512,
		1<<38 - 1, xsaveFeatXsave | xsaveFeatAvx | xsaveFeatAvx2 | xsaveFeatFma | xsaveFeatAmxTile | xsaveFeatMpx}
	for _, n := range names {
		for _, c := range caps {
			for _, lim := range []int{512, 576, 831, 832, 2688, 2696, 4096} {
				v := selectGuestVector(c, emLayout(n), lim)
				p("sgv %s %#x %d %#x %#x %#x %d", n, c, lim, v.xsaveFeatures, v.clearProcFeatures, v.xcr0, v.imageSize)
			}
		}
		for _, x := range []uint64{0, 3, 7, 0xe7, 0x207, 0x2e7} {
			p("ss %s %#x %d", n, x, emLayout(n).standardSize(x))
		}
		for i := 0; i < 8; i++ {
			bv := r.Uint64() & 0x7ffe
			offs, end, err := emLayout(n).compactedOffsets(bv)
			var ol []string
			for j := 2; j < xsaveComponents; j++ {
				if bv&(1<<j) != 0 && err == nil {
					ol = append(ol, fmt.Sprint(offs[j]))
				}
			}
			p("co %s %#x %d %s %s", n, bv, end, strings.Join(ol, ","), emErr(err))
		}
	}
	for i := 0; i < 30; i++ {
		x, a := r.Uint64()&0xff, r.Uint64()&0xff
		p("mf %#x %#x %#x", x, a, missingFeatures(x, a))
	}
	for i := 0; i < 20; i++ {
		a := r.Uint64() & (1<<38 - 1)
		x := []uint64{3, 7, 0xe7}[r.IntN(3)]
		var fs []string
		for _, f := range hiddenFeatures(a, x) {
			fs = append(fs, fmt.Sprint(int(f)))
		}
		p("hf %#x %#x %s", a, x, strings.Join(fs, ","))
	}

	// FP converters over compacted images.
	for i := 0; i < 40; i++ {
		n := names[r.IntN(len(names))]
		l := emLayout(n)
		xcr0 := []uint64{3, 7, 0xe7, 0x207}[r.IntN(4)]
		xcomp := xcr0&^3 | []uint64{0, 1 << 8, 1 << 11, 1 << 12, 1 << 9}[r.IntN(5)]
		if r.IntN(8) == 0 {
			xcomp &^= 4
		}
		_, end, err := l.compactedOffsets(xcomp)
		if err != nil {
			end = 1024
		}
		srcLen := end - []int{0, 0, 0, 64}[r.IntN(4)]
		dstLen := []int{512, 576, l.standardSize(xcr0), l.standardSize(xcr0) + 64, 300}[r.IntN(5)]
		fa, fb := byte(r.Uint32()), byte(r.Uint32())
		ga, gb := byte(r.Uint32()), byte(r.Uint32())
		xbv := r.Uint64() & 0x2ff
		mask := []uint32{0, 0xffff, 0xffbf}[r.IntN(3)]
		compacted := uint64(1 << 63)
		if r.IntN(10) == 0 {
			compacted = 0
		}
		mk := func() ([]byte, []byte) {
			src := make([]byte, max(srcLen, 0))
			emFill(src, fa, fb)
			if len(src) >= xsaveHeaderEnd {
				binary.LittleEndian.PutUint64(src[xsaveOffXstateBV:], xbv)
				binary.LittleEndian.PutUint64(src[xsaveOffXcompBV:], xcomp|compacted)
				binary.LittleEndian.PutUint32(src[fxOffMXCSRMask:], mask)
			}
			dst := make([]byte, dstLen)
			emFill(dst, ga, gb)
			if len(dst) >= xsaveHeaderEnd {
				binary.LittleEndian.PutUint64(dst[xsaveOffXstateBV:], xbv^0x5)
			}
			return src, dst
		}
		src, dst := mk()
		err1 := x86StandardFromCompacted(dst, src, xcr0, l)
		p("s2c %s %#x %#x %d %d %d %d %d %d %#x %#x %d %s %s", n, xcr0, xcomp, srcLen, dstLen, fa, fb, ga, gb, xbv, mask, emBool(compacted != 0), emErr(err1), emSha(dst))
		// x86CompactedFromStandard reads the standard image and updates the compacted state.
		cmp, std := mk()
		err2 := x86CompactedFromStandard(cmp, std, xcr0, l)
		p("c2s %s %#x %#x %d %d %d %d %d %d %#x %#x %d %s %s", n, xcr0, xcomp, srcLen, dstLen, fa, fb, ga, gb, xbv, mask, emBool(compacted != 0), emErr(err2), emSha(cmp))
	}

	// arm64 FP moves through a register batch.
	for i := 0; i < 6; i++ {
		n := []int{520, 520, 519, 600}[r.IntN(4)]
		fa, fb := byte(r.Uint32()), byte(r.Uint32())
		img := make([]byte, n)
		emFill(img, fa, fb)
		b := newRegBatch(regBatchCap)
		err := a64FPToRegs(b, img)
		names, vals := b.view()
		out := make([]byte, n)
		err2 := a64FPFromRegs(out, b, 0)
		p("a64fp %d %d %d %s %d %s %s %s", n, fa, fb, emErr(err), len(names), emSha(vals), emErr(err2), emSha(out))
	}

	// Register batches.
	for i := 0; i < 12; i++ {
		b := newRegBatch(8)
		var ops []string
		res := emPanic(func() string {
			for k := 0; k < 12; k++ {
				name := uint32(r.IntN(6))
				switch r.IntN(7) {
				case 0:
					ops = append(ops, fmt.Sprintf("w%d", name))
					b.want(name)
				case 1:
					v := r.Uint64()
					ops = append(ops, fmt.Sprintf("a%d:%d", name, v))
					b.add64(name, v)
				case 2:
					lo, hi := r.Uint64(), r.Uint64()
					ops = append(ops, fmt.Sprintf("q%d:%d:%d", name, lo, hi))
					b.add128(name, lo, hi)
				case 3:
					s := segmentValue{base: r.Uint64(), limit: r.Uint32(), selector: uint16(r.Uint32()), attr: uint16(r.Uint32())}
					ops = append(ops, fmt.Sprintf("s%d:%d:%d:%d:%d", name, s.base, s.limit, s.selector, s.attr))
					b.addSegment(name, s)
				case 4:
					bs, lim := r.Uint64(), uint16(r.Uint32())
					ops = append(ops, fmt.Sprintf("t%d:%d:%d", name, bs, lim))
					b.addTable(name, bs, lim)
				case 5:
					ops = append(ops, fmt.Sprintf("r%d", name))
					b.remove(name)
				case 6:
					if r.IntN(3) == 0 {
						ops = append(ops, "z")
						b.reset()
					}
				}
			}
			names, vals := b.view()
			var ns []string
			for _, n := range names {
				ns = append(ns, fmt.Sprint(n))
			}
			seg := segmentValue{}
			if b.n > 0 {
				seg = b.segment(0)
			}
			return fmt.Sprintf("%s %s %d:%d:%d:%d", strings.Join(ns, ","), hex.EncodeToString(vals), seg.base, seg.limit, seg.selector, seg.attr)
		})
		p("rb %s %s", strings.Join(ops, ";"), res)
	}

	// Segments and flags.
	for _, sel := range []uint16{0, 0x23, 0x2b, 0x33, 0x10, 0x3b} {
		cs, ok1 := x64UserCSValue(sel)
		ds, ok2 := x64UserDataValue(sel, 0x1234000)
		p("seg %#x %d %#x %#x %#x %#x %d %#x %#x %#x %#x", sel, emBool(ok1), cs.base, cs.limit, cs.selector, cs.attr,
			emBool(ok2), ds.base, ds.limit, ds.selector, ds.attr)
	}
	for i := 0; i < 20; i++ {
		v := r.Uint64()
		if i%2 == 0 {
			v &= 0xffffffffffff
		}
		p("flags %#x %#x %d %d", v, x64UserFlags(v), emBool(x64UserRIPValid(v)), emBool(isCanonicalX64(v)))
	}
	for _, c := range [][2]uint32{{0, 0}, {48, 0}, {48, 39}, {40, 46}, {52, 52}, {30, 0}, {36, 0}, {44, 42}} {
		p("gpabits %d %d %d %d", c[0], c[1], selectGPABits(false, c[0], c[1]), selectGPABits(true, c[0], c[1]))
	}
	for i := 0; i < 24; i++ {
		f := hostFeatures{
			hypervisorPresent:   r.IntN(6) != 0,
			arm64Support:        r.IntN(4) != 0,
			windowsBuild:        []uint32{22631, 26100, 26100, 26200}[r.IntN(4)],
			windowsUBR:          []uint32{1, 3915, 3914, 4000}[r.IntN(4)],
			physicalAddressBits: 40,
			xsaveFeatures:       r.Uint64() & 3,
		}
		p("host %d %d %d %d %#x %s %s", emBool(f.hypervisorPresent), emBool(f.arm64Support), f.windowsBuild, f.windowsUBR,
			f.xsaveFeatures, emErr(checkHost(false, f)), emErr(checkHost(true, f)))
	}
	for _, ps := range []int{4096, 16384, 65536} {
		p("pagesize %d %s", ps, emErr(checkPageSize(ps)))
	}
	p("pflags %d %d", partitionFlags(false), partitionFlags(true))
	for i := 0; i < 6; i++ {
		a := newGPAAllocator(gpaWindowBase, gpaWindowBase+64*pageSize)
		var ops []string
		for k := 0; k < 14; k++ {
			if r.IntN(2) == 0 {
				g, err := a.allocPage()
				ops = append(ops, fmt.Sprintf("p=%#x/%d", g, emBool(err != nil)))
			} else {
				n, al := 1+r.IntN(9), []int{1, 2, 4, 16}[r.IntN(4)]
				g, err := a.allocRunAligned(n, al)
				ops = append(ops, fmt.Sprintf("r%d:%d=%#x/%d", n, al, g, emBool(err != nil)))
			}
		}
		p("gpa %s next=%#x free=%d", strings.Join(ops, ","), a.next, len(a.free))
	}
}
