//go:build ignore

// This file is not part of the oracle build. oracle/golden_systrap_shadow.go
// copies it next to copies of the amd64 cross-platform files of
// pkg/sentry/platform/systrap, renamed to package main.

package main

import (
	"bufio"
	"debug/elf"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

func main() {
	dir := os.Args[1]
	emitFile(filepath.Join(dir, "x86decode.txt"), emitDecode)
	emitFile(filepath.Join(dir, "patcher_amd64.txt"), emitPatcher)
	emitFile(filepath.Join(dir, "viewmap.txt"), emitViewMap)
	emitFile(filepath.Join(dir, "islands.txt"), emitIslands)
	emitFile(filepath.Join(dir, "small.txt"), emitSmall)
	emitFile(filepath.Join(dir, "stubcode_amd64.txt"), emitStub)
	emitFile(filepath.Join(dir, "code_image.txt"), emitCodeImage)
}

func emitFile(path string, fn func(w *bufio.Writer)) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	fn(w)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

// fmtArg formats one argument: - for none, R<reg>, M<seg>.<base>.<scale>.<index>.<disp>, I<imm>, L<rel>.
func fmtArg(a x86asm.Arg) string {
	switch a := a.(type) {
	case nil:
		return "-"
	case x86asm.Reg:
		return fmt.Sprintf("R%d", a)
	case x86asm.Mem:
		return fmt.Sprintf("M%d.%d.%d.%d.%d", a.Segment, a.Base, a.Scale, a.Index, a.Disp)
	case x86asm.Imm:
		return fmt.Sprintf("I%d", int64(a))
	case x86asm.Rel:
		return fmt.Sprintf("L%d", int32(a))
	}
	panic(fmt.Sprintf("arg %T", a))
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// fmtInst formats a decode result.
func fmtInst(inst x86asm.Inst, err error) string {
	var sb strings.Builder
	e := "ok"
	if err != nil {
		e = strings.ReplaceAll(err.Error(), " ", "_")
	}
	fmt.Fprintf(&sb, "%s %d %d %x %d %d %d %d %d %d %d%d%d%d", e, inst.Len, inst.Op, inst.Opcode, inst.Mode, inst.AddrSize, inst.DataSize,
		inst.MemBytes, inst.PCRel, inst.PCRelOff, b2i(inst.Broadcast), b2i(inst.Zeroing), b2i(inst.SAE), inst.Rounding)
	sb.WriteString(" p")
	np := len(inst.Prefix)
	for np > 0 && inst.Prefix[np-1] == 0 {
		np--
	}
	for _, p := range inst.Prefix[:np] {
		fmt.Fprintf(&sb, ",%x", uint16(p))
	}
	sb.WriteString(" a")
	na := len(inst.Args)
	for na > 0 && inst.Args[na-1] == nil {
		na--
	}
	for _, a := range inst.Args[:na] {
		sb.WriteString("," + fmtArg(a))
	}
	return sb.String()
}

// textOf returns the bytes of the .text section of an ELF file.
func textOf(path string) []byte {
	f, err := elf.Open(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	s := f.Section(".text")
	b, err := s.Data()
	if err != nil {
		panic(err)
	}
	return b
}

// refPath returns a path in the reference tree.
func refPath(parts ...string) string {
	wd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	return filepath.Join(append([]string{wd, "..", ".references"}, parts...)...)
}

// codeCorpus returns real x86 code: the vDSO text and the sysmsg handler.
func codeCorpus() []byte {
	vdso := textOf(refPath("pkg", "sentry", "loader", "vdsodata", "vdso_amd64.so"))
	blob, err := os.ReadFile(refPath("pkg", "sentry", "platform", "systrap", "sysmsg", "sighandler.built-in.amd64.bin"))
	if err != nil {
		panic(err)
	}
	return append(append([]byte{}, vdso...), blob...)
}

// randInsn returns random bytes biased toward prefixes and interesting opcodes.
func randInsn(r *rand.Rand) []byte {
	n := 1 + r.IntN(15)
	b := make([]byte, n)
	pre := []byte{0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3, 0x48, 0x4c, 0x41, 0xc5, 0xc4, 0x62, 0x0f}
	for i := range b {
		switch r.IntN(6) {
		case 0:
			b[i] = pre[r.IntN(len(pre))]
		default:
			b[i] = byte(r.Uint32())
		}
	}
	// Valid VEX and EVEX payload bits are common in real code.
	if r.IntN(3) == 0 && n >= 4 {
		switch r.IntN(3) {
		case 0:
			b[0] = 0xc5
		case 1:
			b[0], b[1] = 0xc4, 0xe0|byte(1+r.IntN(3))
		default:
			b[0], b[1], b[2] = 0x62, 0xf0|byte(1+r.IntN(3)), byte(r.Uint32())|0x04
		}
	}
	return b
}

func emitDecode(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(1, 2))
	cases := [][]byte{
		{0xc5, 0xf8, 0x77}, {0xc5, 0xfc, 0x77}, {0xc5, 0x78, 0x77}, {0xc4, 0xe1, 0x78, 0x77},
		{0xc4, 0xe1, 0x7c, 0x77}, {0xc4, 0xe1, 0xf8, 0x77},
		{0xc5, 0xf9, 0xef, 0xc0}, {0xc4, 0xe2, 0x7d, 0x17, 0xc0}, {0xc5, 0xf9, 0x70, 0xc0, 0x1b},
		{0x62, 0xf3, 0x7d, 0x48, 0x25, 0xc1, 0x01}, {0x48, 0x8d, 0x65, 0xd8}, {0x0f, 0x05},
		{0xc5, 0xf0, 0x77, 0x90}, {0xc5, 0xf9, 0x77, 0x90}, {0xc4, 0xe2, 0x78, 0x77, 0x90},
		{0x48, 0x8d, 0x05, 0xcd, 0x2e, 0x99, 0xfe}, {0x65, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00},
		{0x64, 0xc5, 0xf8, 0x77}, {0x67, 0x65, 0xc5, 0xf9, 0xef, 0x00}, {0x2e, 0x62, 0xf1, 0x7c, 0x48, 0x10, 0x40, 0x01},
		{0x48, 0xa1, 1, 2, 3, 4, 5, 6, 7, 0x88}, {0xa3, 0, 0, 0, 0x80, 0, 0, 0, 0},
		{0x8b, 0x80, 0x00, 0x00, 0x00, 0x80}, {0xf3, 0x48, 0x0f, 0xae, 0xc0}, {0xf3, 0x0f, 0xae, 0xd8},
		{0xcd, 0x2e}, {0x0f, 0x34}, {0xf3, 0x90}, {0x90}, {0x66, 0x90}, {0x48, 0x90}, {0x43, 0x90},
		{0xf0, 0x48, 0x01, 0x07}, {0xf0, 0x01, 0xc0}, {0xf2, 0xf0, 0x48, 0x0f, 0xb1, 0x0a}, {0xf3, 0xa4}, {0xf3, 0x48, 0xab},
		{0x2e, 0x74, 0x05}, {0x3e, 0x0f, 0x84, 1, 2, 3, 4}, {0xf2, 0xe8, 0, 0, 0, 0}, {0xf2, 0xc3},
		{0x66, 0xf2, 0x0f, 0x38, 0xf1, 0xc1}, {0xf3, 0x0f, 0x1e, 0xfa}, {0x67, 0x8b, 0x04, 0x24}, {0x67, 0xac},
		{0x9a, 1, 2, 3, 4, 5, 6}, {0xea, 1, 2, 3, 4, 5, 6}, {0x8e, 0xf8}, {0x0f, 0x20, 0xc0}, {0xf0, 0x0f, 0x20, 0xc0},
		{0xd9, 0xc1}, {0xdd, 0x04, 0x24}, {0x0f, 0x6f, 0xc1}, {0x66, 0x0f, 0x6f, 0x04, 0x24},
		{0xc4, 0xe2, 0x79, 0x90, 0x04, 0x88}, {0xc4, 0xe2, 0xfd, 0x93, 0x04, 0xc8}, {0x62, 0xf2, 0x7d, 0x49, 0x90, 0x04, 0x88},
		{0x62, 0xf1, 0xfd, 0x58, 0x58, 0x40, 0x01}, {0x62, 0xf1, 0x7c, 0x18, 0x58, 0xc1}, {0x62, 0xf1, 0x7c, 0x48, 0x58, 0x40, 0x02},
		{0xc4, 0xe3, 0x79, 0x4a, 0xc1, 0x20}, {0xc4, 0xe2, 0x70, 0xf2, 0xc2}, {0xc4, 0xe2, 0xf8, 0xf3, 0xc8},
		{}, {0x66}, {0xf0}, {0x0f}, {0xc5}, {0x62}, {0x65, 0x65, 0x65, 0x65, 0x65, 0x65, 0x65, 0x65, 0x65, 0x65, 0x65, 0x65, 0x65, 0x65, 0x90},
		{0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x90},
	}
	for i := 0; i < 3000; i++ {
		cases = append(cases, randInsn(r))
	}
	for _, c := range cases {
		for _, mode := range []int{64, 32, 16} {
			if mode != 64 && r.IntN(4) != 0 {
				continue
			}
			inst, err := x86asm.Decode(c, mode)
			fmt.Fprintf(w, "d %x %d %s\n", c, mode, fmtInst(inst, err))
		}
		inst, err := decodeX86(c)
		fmt.Fprintf(w, "x %x %s\n", c, fmtInst(inst, err))
	}
	// Every offset of real code, so prefixes and boundaries of compiled
	// code are covered.
	code := codeCorpus()
	fmt.Fprintf(w, "corpus %d\n", len(code))
	for off := 0; off < len(code); off++ {
		inst, err := decodeX86(code[off:])
		fmt.Fprintf(w, "c %s\n", fmtInst(inst, err))
	}
	fmt.Fprintf(w, "mode %v\n", fmtInst(x86asm.Decode([]byte{0x90}, 8)))
}

func fmtSites(sites []amd64Site) string {
	var sb strings.Builder
	sb.WriteString("s")
	for _, s := range sites {
		fmt.Fprintf(&sb, ",%d:%d:%d:%d:%d", s.Offset, s.Len, s.Kind, s.Reg, b2i(s.Wide))
	}
	return sb.String()
}

func fmtHidden(hs []amd64HiddenExit) string {
	var sb strings.Builder
	sb.WriteString("h")
	for _, h := range hs {
		fmt.Fprintf(&sb, ",%d:%d:%d:%d:%d", h.ExitOffset, h.ExitKind, b2i(h.HasOuter), h.OuterOffset, h.OuterLen)
	}
	return sb.String()
}

// fmtDiff lists the bytes of b that differ from orig.
func fmtDiff(orig, b []byte) string {
	var sb strings.Builder
	sb.WriteString("w")
	for i := range b {
		if b[i] != orig[i] {
			fmt.Fprintf(&sb, ",%d:%x", i, b[i])
		}
	}
	return sb.String()
}

func cloneB(b []byte) []byte { return append([]byte{}, b...) }

// patchCase runs the whole patch pipeline on one page and writes the results.
func patchCase(w *bufio.Writer, before, page, after []byte) {
	for _, gs := range []bool{false, true} {
		sites := scanAMD64GS(before, page, after, gs)
		fmt.Fprintf(w, "scan %d %s\n", b2i(gs), fmtSites(sites))
		if !gs {
			continue
		}
		patched := cloneB(page)
		spill, err := patchAMD64(patched, sites)
		if err != nil {
			fmt.Fprintf(w, "patch err %s\n", err)
			continue
		}
		fmt.Fprintf(w, "patch %d %s\n", spill, fmtDiff(page, patched))
		fmt.Fprintf(w, "remain %d %d\n", b2i(hasRemainingKernelExit(before, patched, after)), b2i(hasRemainingKernelExit(before, page, after)))
		hidden := scanAMD64HiddenExits(before, page, after, patched)
		fmt.Fprintf(w, "hidden %s\n", fmtHidden(hidden))
		fmt.Fprintf(w, "hiddennil %s\n", fmtHidden(scanAMD64HiddenExits(before, page, after, nil)))
		p2 := cloneB(patched)
		added, prev := applyAMD64HiddenExits(p2, page, hidden)
		fmt.Fprintf(w, "apply %s t%v %s\n", fmtSites(added), prev, fmtDiff(patched, p2))
	}
}

func biasedFill(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	pats := [][]byte{{0x0f, 0x05}, {0xf3, 0x48}, {0x0f, 0xae}, {0x65}, {0x64}, {0xcd, 0x2e}, {0x0f, 0x34},
		{0x48, 0xb8}, {0xc5, 0xf8, 0x77}, {0x90}, {0x65, 0x48, 0x8b, 0x04, 0x25}, {0xf3, 0x48, 0x0f, 0xae, 0xc0}}
	for i := 0; i < n; i++ {
		if r.IntN(12) == 0 {
			p := pats[r.IntN(len(pats))]
			copy(b[i:], p)
		}
	}
	return b
}

func emitPatcher(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(3, 4))
	nops := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = 0x90
		}
		return b
	}
	cat := func(parts ...[]byte) []byte {
		var b []byte
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}
	fixed := [][3][]byte{
		{nil, cat(nops(5), []byte{0x0f, 0x05}, nops(3)), nil},
		{nil, []byte{0xc5, 0xf8, 0x77, 0x0f, 0x05, 0xc3}, nil},
		{nil, cat(nops(64), []byte{0x48, 0xb8, 0x0f, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90}, []byte{0xc3}), nil},
		{nil, cat(nops(64), []byte{0xb0, 0x0f, 0x05, 0x11, 0x22, 0x33, 0x44, 0xc3}), nil},
		{nil, cat(nops(64), []byte{0x48, 0xb8, 0x0f, 0x05, 0x11, 0x22, 0x0f, 0x05, 0x33, 0x44}, []byte{0xb9, 0xcd, 0x2e, 0x0f, 0x34}, []byte{0xc3}), nil},
		{nops(64), cat(nops(4094), []byte{0x48, 0xb8}), []byte{0x0f, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90}},
		{cat(nops(62), []byte{0x48, 0xb8}), cat([]byte{0x0f, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3}, nops(40)), nil},
		{nil, []byte{0x66, 0x0f, 0x05, 0xc3}, nil},
		{nil, []byte{0xf3, 0x48, 0x0f, 0xae, 0xc0, 0xc3}, nil},
		{nil, []byte{0xf3, 0x0f, 0xae, 0xc8, 0xf3, 0x0f, 0xae, 0xd0, 0xf3, 0x49, 0x0f, 0xae, 0xdf, 0xc3}, nil},
		{nil, []byte{0x65, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0, 0x65, 0x8b, 0x07, 0x65, 0x48, 0x8d, 0x07, 0xc3}, nil},
		{[]byte{0x0f}, []byte{0x05, 0x90}, nil},
		{nil, []byte{0x90, 0x0f}, []byte{0x05}},
		{nil, []byte{0xcd, 0x2e, 0x0f, 0x34, 0xc3}, nil},
	}
	for _, c := range fixed {
		fmt.Fprintf(w, "case %x %x %x\n", c[0], c[1], c[2])
		patchCase(w, c[0], c[1], c[2])
	}
	for i := 0; i < 150; i++ {
		var before, after []byte
		if i%4 != 0 {
			before = biasedFill(r, r.IntN(65))
		}
		if i%5 != 0 {
			after = biasedFill(r, r.IntN(16))
		}
		page := biasedFill(r, 1+r.IntN(400))
		fmt.Fprintf(w, "case %x %x %x\n", before, page, after)
		patchCase(w, before, page, after)
	}
	// Real code in chunks.
	code := codeCorpus()
	for off := 0; off < len(code); off += 512 {
		end := min(off+512, len(code))
		before := code[max(0, off-64):off]
		after := code[end:min(end+15, len(code))]
		fmt.Fprintf(w, "corpus %d %d %d %d\n", max(0, off-64), off, end, min(end+15, len(code)))
		patchCase(w, before, code[off:end], after)
	}
	// Patch errors.
	good := func() []byte { return []byte{0x90, 0x0f, 0x05, 0x90} }
	errCases := []struct {
		page  []byte
		sites []amd64Site
	}{
		{good(), []amd64Site{{Offset: 4, Len: 2, Kind: amd64SiteSyscall}}},
		{good(), []amd64Site{{Offset: -2, Len: 2, Kind: amd64SiteSyscall}}},
		{good(), []amd64Site{{Offset: 1, Len: 3, Kind: amd64SiteSyscall}}},
		{good(), []amd64Site{{Offset: 0, Len: 2, Kind: amd64SiteSyscall}}},
		{[]byte{0x90}, []amd64Site{{Offset: -1, Len: 2, Kind: amd64SiteSyscall}}},
		{good(), []amd64Site{{Offset: 0, Len: 3, Kind: amd64SiteRDFSBASE}}},
		{good(), []amd64Site{{Offset: 0, Len: 2}}},
		{good(), []amd64Site{{Offset: 0, Len: 1, Kind: amd64SiteGSMem}}},
		{good(), []amd64Site{{Offset: 0, Len: 1, Kind: amd64SiteGuardedInsn}}},
		{good(), []amd64Site{{Offset: 0, Len: 2, Kind: amd64SiteInt2E}}},
		{good(), []amd64Site{{Offset: 1, Len: 2, Kind: amd64SiteSyscall}, {Offset: 3, Len: 4, Kind: amd64SiteRDFSBASE}}},
		{good(), []amd64Site{{Offset: 0, Len: 2, Kind: amd64SiteGuardedInsn}, {Offset: 3, Len: 2, Kind: amd64SiteGSMem}}},
	}
	for _, c := range errCases {
		p := cloneB(c.page)
		spill, err := patchAMD64(p, c.sites)
		fmt.Fprintf(w, "perr %x %s %d %v %s\n", c.page, fmtSites(c.sites), spill, err, fmtDiff(c.page, p))
	}
	// Island placement.
	for i := 0; i < 400; i++ {
		site := r.Uint64() >> uint(r.IntN(40))
		var base uint64
		switch r.IntN(3) {
		case 0:
			base = site + uint64(r.Int64N(1<<31))
		case 1:
			base = site - uint64(r.Int64N(1<<31))
		default:
			base = r.Uint64() >> uint(r.IntN(40))
		}
		fmt.Fprintf(w, "island %x %x %d %d\n", site, base, b2i(amd64IslandBaseSafe(site, base)), b2i(amd64IslandBaseSafeForPage(site, base)))
	}
	for i := 0; i < 300; i++ {
		lo := r.Int64N(1<<33) - 1<<32
		hi := lo + r.Int64N(1<<(1+r.IntN(30)))
		if r.IntN(10) == 0 {
			hi = lo - 1
		}
		fmt.Fprintf(w, "rel32 %d %d %d\n", lo, hi, b2i(rel32UpperHalfPoisoned(lo, hi)))
	}
	for i := 0; i < 200; i++ {
		start := r.Uint64() >> uint(r.IntN(50))
		size := uint64(4 << r.IntN(2))
		hw := start
		switch r.IntN(3) {
		case 0:
			hw = (start | 0xfff) + 1
		case 1:
			start = start | 0xffc
			hw = (start | 0xfff) + 1
		}
		fmt.Fprintf(w, "gsfault %x %x %d %x\n", hw, start, size, gsFaultAddr(hw, start, size))
	}
	for i := 0; i < 30; i++ {
		start := r.IntN(4000)
		n := 1 + r.IntN(5)
		insn := make([]uint8, n)
		for j := 1; j < n; j++ {
			insn[j] = insn[j-1] + uint8(1+r.IntN(7))
		}
		s := amd64Site{Offset: start + int(insn[n-1]) + 1 + r.IntN(4), Len: 2, Kind: amd64SiteSyscall, Reg: uint8(r.IntN(16)), Wide: r.IntN(2) == 0}
		slot := r.Uint64() >> 20
		m := preWindowSites(start, slot, insn, s)
		keys := make([]int, 0, len(m))
		for k := range m {
			keys = append(keys, int(k))
		}
		sort.Ints(keys)
		fmt.Fprintf(w, "prewin %d %x %x %s", start, slot, insn, fmtSites([]amd64Site{s}))
		for _, k := range keys {
			si := m[uint16(k)]
			fmt.Fprintf(w, " %d:%d:%d:%d:%d:%d:%d:%d:%x:%x", k, si.kind, si.reg, si.scratch, b2i(si.wide), b2i(si.store), si.length, si.disp, si.tail, si.entry)
		}
		fmt.Fprintf(w, " %d\n", siteInfo{wide: s.Wide}.gsAccessSize())
	}
}
