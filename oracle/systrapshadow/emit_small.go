//go:build ignore

// This file is not part of the oracle build. It joins emit_amd.go in the
// amd64 shadow of pkg/sentry/platform/systrap and drives the small pure
// files: viewmap, islandarena, islandslot, windowlayout, stubimage,
// fault_access, and the sysmsg budget.

package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
)

// logHost records the host calls of a windowMap and fails the call whose
// number is failAt.
type logHost struct {
	w      *bufio.Writer
	n      int
	failAt int
}

func (h *logHost) call(s string) error {
	h.n++
	fail := h.n == h.failAt
	fmt.Fprintf(h.w, " %s", s)
	if fail {
		fmt.Fprint(h.w, "!")
		return errors.New("host failure")
	}
	return nil
}

func (h *logHost) SplitPlaceholder(addr, size uint64) error {
	return h.call(fmt.Sprintf("S%x+%x", addr, size))
}

func (h *logHost) CoalescePlaceholders(addr, size uint64) error {
	return h.call(fmt.Sprintf("C%x+%x", addr, size))
}

func (h *logHost) MapView(addr, size uint64, backing viewBacking, off uint64, prot viewProt) error {
	return h.call(fmt.Sprintf("M%x+%x:%v:%x:%d", addr, size, backing, off, prot))
}

func (h *logHost) UnmapView(addr uint64) error {
	return h.call(fmt.Sprintf("U%x", addr))
}

func (h *logHost) ProtectView(addr, size uint64, prot viewProt) error {
	return h.call(fmt.Sprintf("P%x+%x:%d", addr, size, prot))
}

func fmtExtents(m *windowMap) string {
	var sb strings.Builder
	sb.WriteString("e")
	for _, e := range m.ext {
		if e.view == nil {
			fmt.Fprintf(&sb, ",%x+%x", e.addr, e.size)
		} else {
			fmt.Fprintf(&sb, ",%x+%x:%v:%x:%d", e.addr, e.size, e.view.backing, e.view.off, e.view.prot)
		}
	}
	return sb.String()
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	return fmt.Sprintf("%q:%d", err.Error(), b2i(errors.Is(err, errWindowBroken)))
}

func emitViewMap(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(5, 6))
	for seq := 0; seq < 60; seq++ {
		const base, limit = 0x10000, 0x10000 + 64*0x1000
		failAt := 0
		if seq%3 == 2 {
			failAt = 1 + r.IntN(40)
		}
		h := &logHost{w: w, failAt: failAt}
		lo := newWindowMap(h, base, limit)
		hi := newWindowMap(h, limit+0x10000, limit+0x10000+16*0x1000)
		g := newGuestWindows(lo, hi)
		fmt.Fprintf(w, "seq %d %d\n", seq, failAt)
		for op := 0; op < 25; op++ {
			pages := uint64(1 + r.IntN(12))
			addr := uint64(base) + uint64(r.IntN(70))*0x1000
			if r.IntN(10) == 0 {
				addr = limit + 0x10000 + uint64(r.IntN(20))*0x1000
			}
			if r.IntN(25) == 0 {
				addr += 0x10
			}
			size := pages * 0x1000
			prot := viewProt(r.IntN(5))
			var err error
			switch k := r.IntN(10); {
			case k < 5:
				backing := fmt.Sprintf("b%d", r.IntN(3))
				off := uint64(r.IntN(100)) * 0x1000
				fmt.Fprintf(w, "map %x %x %s %x %d:", addr, size, backing, off, prot)
				err = g.Map(addr, size, backing, off, prot)
			case k < 8:
				fmt.Fprintf(w, "unmap %x %x:", addr, size)
				err = g.Unmap(addr, size)
			default:
				fmt.Fprintf(w, "protect %x %x %d:", addr, size, prot)
				err = g.Protect(addr, size, prot)
			}
			fmt.Fprintf(w, " => %s %s %s %d\n", errText(err), fmtExtents(lo), fmtExtents(hi), g.generation())
			for _, a := range []uint64{addr, addr + 0x1000, base, limit + 0x10000} {
				v, start, ok := g.Lookup(a)
				fmt.Fprintf(w, "lookup %x %d %v %x %d %x\n", a, b2i(ok), v.backing, v.off, v.prot, start)
			}
		}
	}
}

func emitIslands(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(7, 8))
	const islandBase = 0x47b0000
	for seq := 0; seq < 40; seq++ {
		var a slotArena
		eps := newSlotEpochs()
		readers := []*epochReader{eps.newReader(), eps.newReader(), eps.newReader()}
		fmt.Fprintf(w, "seq %d\n", seq)
		live := map[uint32]uint32{}
		for op := 0; op < 60; op++ {
			switch k := r.IntN(10); k {
			case 0, 1, 2:
				size := uint32(1 + r.IntN(200))
				off, ok := a.alloc(size)
				fmt.Fprintf(w, "alloc %d %d %d", size, off, b2i(ok))
				if ok {
					if r.IntN(4) != 0 {
						site := uint64(0x400000 + r.IntN(1<<20))
						rec := islandSlot{site: site, size: size, jmpVA: site - uint64(r.IntN(3)), resume: uint64(r.IntN(2)) * (site + 7)}
						a.record(off, rec)
						fmt.Fprintf(w, " rec %x %x %x", rec.site, rec.jmpVA, rec.resume)
					}
					live[off] = size
				}
			case 3:
				if off, size, ok := pickSlot(r, live); ok {
					a.discard(off, size)
					delete(live, off)
					fmt.Fprintf(w, "discard %d %d", off, size)
				} else {
					fmt.Fprint(w, "none")
				}
			case 4, 5:
				if off, size, ok := pickSlot(r, live); ok {
					at := eps.retire()
					a.retire(off, size, at)
					delete(live, off)
					fmt.Fprintf(w, "retire %d %d %d", off, size, at)
				} else {
					fmt.Fprint(w, "none")
				}
			case 6:
				idx := r.IntN(len(readers))
				rd := readers[idx]
				act := r.IntN(4)
				pin := uint64(islandBase + 16*r.IntN(16))
				switch act {
				case 0:
					rd.goOnline()
				case 1:
					rd.goOffline(pin)
				case 2:
					rd.setPin(pin)
				default:
					rd.clearPin()
				}
				fmt.Fprintf(w, "reader %d %d %x => %d %x", idx, act, pin, rd.epoch.Load(), rd.pin.Load())
			case 7:
				snap := eps.snapshot()
				freed := a.reclaim(islandBase, &snap)
				fmt.Fprintf(w, "reclaim %x %v %d", snap.oldest, snap.pins, freed)
			default:
				rel := uint32(r.IntN(4096))
				s, off, ok := a.containing(rel)
				ls, lok := a.lookup(rel &^ 15)
				fmt.Fprintf(w, "contain %d %d %d %x %d %x", rel, b2i(ok), off, s.site, b2i(lok), ls.site)
			}
			var resumes []uint64
			a.resumes(func(pc uint64) { resumes = append(resumes, pc) })
			sort.Slice(resumes, func(i, j int) bool { return resumes[i] < resumes[j] })
			fmt.Fprintf(w, " | %x %d %d %x\n", a.used, a.quarantineUnits, len(a.quarantine), resumes)
		}
	}
	for i := 0; i < 50; i++ {
		s := islandSlot{site: uint64(0x400000 + r.IntN(4096)), size: uint32(16 + r.IntN(64)), jmpVA: uint64(0x400000 + r.IntN(4096))}
		if r.IntN(2) == 0 {
			n := 1 + r.IntN(4)
			s.insn = make([]uint8, n)
			for j := 1; j < n; j++ {
				s.insn[j] = s.insn[j-1] + uint8(1+r.IntN(6))
			}
		}
		slotVA := uint64(0x47b0000 + 16*r.IntN(64))
		pc := slotVA + uint64(r.IntN(int(s.size)+8)) - 4
		g, ok := s.guestPC(slotVA, pc)
		p := plainSlot(s.site, s.size)
		fmt.Fprintf(w, "slot %x %d %x %x %x %x %d %x %d %d %x %d\n", s.site, s.size, s.jmpVA, s.insn, slotVA, pc, b2i(s.contains(slotVA, pc)), g, b2i(ok), p.size, p.jmpVA, slotUnits(s.size))
	}
}

func pickSlot(r *rand.Rand, live map[uint32]uint32) (uint32, uint32, bool) {
	if len(live) == 0 {
		return 0, 0, false
	}
	keys := make([]uint32, 0, len(live))
	for k := range live {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	k := keys[r.IntN(len(keys))]
	return k, live[k], true
}

func emitSmall(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(9, 10))
	// Window layout.
	layout := windowLayout{{"low", 0x10000, 0x7fff0000}, {"mid", 0x100000000, 0x200000000}, {"high", 0x200000000, 0x300000000}, {"top", 0x400000000, 0x7ffffffff000}}
	fmt.Fprintf(w, "min %x holes", layout.min())
	for _, h := range layout.holes() {
		fmt.Fprintf(w, " %x-%x", h.Start, h.End)
	}
	fmt.Fprintln(w)
	for i := 0; i < 200; i++ {
		va := r.Uint64() >> uint(r.IntN(64))
		size := r.Uint64() >> uint(r.IntN(64))
		if r.IntN(3) == 0 {
			va = layout[r.IntN(len(layout))].base + uint64(r.IntN(0x10000))
			size = uint64(r.IntN(0x100000))
		}
		fmt.Fprintf(w, "contains %x %x %d\n", va, size, b2i(layout.contains(va, size)))
	}
	// Stub images.
	for _, m := range []uint16{peMachineAMD64, peMachineARM64} {
		fmt.Fprintf(w, "image %x %x\n", m, buildStubImage(m))
	}
	// Fault access inference.
	var f faultAccessInferrer
	for i := 0; i < 300; i++ {
		var info linux.SignalInfo
		info.Signo = int32(linux.SIGSEGV)
		info.Code = int32(r.IntN(4))
		addr := uint64(0x1000 * (1 + r.IntN(4)))
		ip := addr
		if r.IntN(3) != 0 {
			ip = uint64(0x400000 + 4*r.IntN(3))
		}
		info.SetAddr(addr)
		sigErr := uint64(0)
		if r.IntN(5) == 0 {
			sigErr = uint64(r.IntN(8))
		}
		reported := hostarch.AccessType{Read: r.IntN(2) == 0, Write: r.IntN(2) == 0, Execute: r.IntN(2) == 0}
		before := sigErr
		got := f.infer(reported, &sigErr, ip, &info)
		fmt.Fprintf(w, "infer %d %d %x %x %d%d%d %d%d%d %d %d", info.Code, before, ip, addr, b2i(reported.Read), b2i(reported.Write), b2i(reported.Execute),
			b2i(got.Read), b2i(got.Write), b2i(got.Execute), sigErr, b2i(f.pending))
		if r.IntN(10) == 0 {
			f.reset()
			fmt.Fprint(w, " reset")
		}
		fmt.Fprintln(w)
	}
	// Sysmsg thread budget.
	for i := 0; i < 100; i++ {
		active, out, nr, limit := r.IntN(10), r.IntN(5), r.IntN(10), r.IntN(12)
		fmt.Fprintf(w, "budget %d %d %d %d %d %d\n", active, out, nr, limit, b2i(canCreateSysmsgThread(active, out, nr, limit)), sysmsgThreadLimit(limit))
	}
}

// codeImageInput returns the bytes of one golden input: a file of the
// reference tree or a stub image, with a mutation.
func codeImageInput(src, mut string, arg int) []byte {
	var b []byte
	switch src {
	case "stub-amd64":
		b = buildStubImage(peMachineAMD64)
	case "stub-arm64":
		b = buildStubImage(peMachineARM64)
	default:
		var err error
		b, err = os.ReadFile(refPath(strings.Split(src, "/")...))
		if err != nil {
			panic(err)
		}
	}
	b = append([]byte{}, b...)
	switch mut {
	case "trunc":
		b = b[:min(arg, len(b))]
	case "noshdr":
		for i := 40; i < 48; i++ {
			b[i] = 0
		}
		b[60], b[61], b[62], b[63] = 0, 0, 0, 0
	case "elfmachine":
		binary.LittleEndian.PutUint16(b[18:], uint16(arg))
	case "pemachine":
		binary.LittleEndian.PutUint16(b[0x44:], uint16(arg))
	case "peopt":
		binary.LittleEndian.PutUint16(b[0x58:], uint16(arg))
	case "noexec":
		// Clear PF_X of every program header.
		phoff := binary.LittleEndian.Uint64(b[32:])
		phnum := binary.LittleEndian.Uint16(b[56:])
		for i := 0; i < int(phnum); i++ {
			b[phoff+uint64(i)*56+4] &^= 1
		}
	}
	return b
}

func emitCodeImage(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(19, 20))
	type input struct {
		src, mut string
		arg      int
	}
	inputs := []input{
		{"pkg/sentry/loader/vdsodata/vdso_amd64.so", "-", 0},
		{"pkg/sentry/loader/vdsodata/vdso_arm64.so", "-", 0},
		{"pkg/sentry/loader/vdsodata/vdso_amd64.so", "noshdr", 0},
		{"pkg/sentry/loader/vdsodata/vdso_amd64.so", "noexec", 0},
		{"pkg/sentry/loader/vdsodata/vdso_amd64.so", "trunc", 40},
		{"pkg/sentry/loader/vdsodata/vdso_amd64.so", "elfmachine", 183},
		{"runsc/sandbox/bpf/af_xdp_ebpf.o", "-", 0},
		{"runsc/sandbox/bpf/af_xdp_ebpf.o", "elfmachine", 62},
		{"stub-amd64", "-", 0},
		{"stub-arm64", "-", 0},
		{"stub-amd64", "pemachine", 0xaa64},
		{"stub-amd64", "peopt", 0x10b},
		{"stub-amd64", "trunc", 0x100},
		{"pkg/sentry/platform/systrap/sysmsg/sighandler.built-in.amd64.bin", "-", 0},
	}
	for _, in := range inputs {
		b := codeImageInput(in.src, in.mut, in.arg)
		ci, err := parseCodeImage(bytes.NewReader(b))
		fmt.Fprintf(w, "image %s %s %d", in.src, in.mut, in.arg)
		if err != nil {
			fmt.Fprintln(w, " err")
			continue
		}
		fmt.Fprint(w, " loads")
		for _, l := range ci.loads {
			fmt.Fprintf(w, " %x:%x:%x", l.vaddr, l.off, l.filesz)
		}
		fmt.Fprint(w, " exec")
		for _, s := range ci.exec {
			fmt.Fprintf(w, " %x-%x", s.lo, s.hi)
		}
		fmt.Fprintln(w)
		for i := 0; i < 20; i++ {
			base := uint64(0x7f0000000000 + 0x1000*r.IntN(64))
			off := uint64(0x1000 * r.IntN(8))
			if r.IntN(4) == 0 {
				off = r.Uint64() >> 40
			}
			bias, ok := ci.bias(base, off)
			fmt.Fprintf(w, "bias %x %x %x %d", base, off, bias, b2i(ok))
			if ok {
				for _, s := range ci.codeInRange(base, blockSize, bias) {
					fmt.Fprintf(w, " %x-%x", s.lo, s.hi)
				}
			}
			fmt.Fprintln(w)
		}
	}
	scopes := []codeScope{{all: true}, {none: true}, {spans: []span{{0x1000, 0x1800}, {0x1900, 0x2000}}}}
	for _, s := range scopes {
		for i := 0; i < 20; i++ {
			a := uint64(0x1000 + r.IntN(0x1100))
			n := uint64(r.IntN(0x300))
			fmt.Fprintf(w, "scope %d %d %x %x %d %d\n", b2i(s.all), b2i(s.none), a, n, b2i(s.containsRange(a, n)), b2i(s.proven()))
		}
	}
}
