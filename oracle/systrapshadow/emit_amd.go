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
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

func main() {
	dir := os.Args[1]
	emitFile(filepath.Join(dir, "x86decode.txt"), emitDecode)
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
