package main

// Golden data for the encoders and decoders of
// pkg/sentry/platform/hvcommon (x86.go, a64.go, and ReserveForMap of
// pagetables.go). Each line holds the inputs and the results, so the C#
// replay (tests/Gvx.Tests/HvcommonGoldenTests.cs) needs no random stream.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

func init() { registerGolden("hvcommon", goldenHvcommon) }

func goldenHvcommon(dir string) error {
	r := rand.New(rand.NewPCG(1500, 5))
	return createText(filepath.Join(dir, "hvcommon.txt"), func(w *bufio.Writer) { goldenHvcommonText(w, r) })
}

func hvAccess(at hostarch.AccessType) string {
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

func hvPanic(fn func() string) (s string) {
	defer func() {
		if p := recover(); p != nil {
			s = fmt.Sprintf("panic %v", p)
		}
	}()
	return fn()
}

func hvWords(ws []uint32) string {
	var o []string
	for _, w := range ws {
		o = append(o, fmt.Sprint(w))
	}
	return strings.Join(o, ",")
}

func goldenHvcommonText(w *bufio.Writer, r *rand.Rand) {
	p := func(format string, v ...any) {
		fmt.Fprintf(w, format, v...)
		w.WriteByte('\n')
	}
	pick := func() uint64 {
		switch r.IntN(3) {
		case 0:
			return uint64(r.IntN(0x10000))
		case 1:
			return []uint64{0, 1, 0x7fffffffffff, 0x800000000000, 0xff00000000001000, 0x0080000000000000, ^uint64(0)}[r.IntN(7)]
		}
		return r.Uint64()
	}

	for i := 0; i < 120; i++ {
		vec := uint64(i % 40)
		errCode, cr2, rip := uint64(r.IntN(32)), pick(), pick()
		sig, at, hasAddr, addr, err := hvcommon.ClassifyX86Exception(vec, errCode, cr2, rip)
		if err != nil {
			p("x86 %d %d %d %d => err %s", vec, errCode, cr2, rip, err)
			continue
		}
		p("x86 %d %d %d %d => %d %d %d %s %t %d", vec, errCode, cr2, rip, sig.Signo, sig.Code, sig.Addr(), hvAccess(at), hasAddr, addr)
	}
	for v := -1; v < 33; v++ {
		p("errcode %d => %t", v, hvcommon.VectorHasErrorCode(v))
	}
	for i := 0; i < 5; i++ {
		top := pick()
		tss := make([]byte, hvcommon.TSSSize+8)
		for j := range tss {
			tss[j] = 0xAA
		}
		hvcommon.FillTSS(tss, top)
		p("tss %d => %s", top, hex.EncodeToString(tss))
	}
	for i := 0; i < 20; i++ {
		h, dpl := pick(), r.IntN(8)
		g := hvcommon.IDTGate(h, dpl)
		p("gate %d %d => %s", h, dpl, hex.EncodeToString(g[:]))
	}
	for i := 0; i < 40; i++ {
		kind, reg, disp := r.IntN(7), r.IntN(16), r.Uint32()
		b := []byte{0x90}
		switch kind {
		case 0:
			b = hvcommon.AppendSwapgs(b)
		case 1:
			b = hvcommon.AppendHlt(b)
		case 2:
			b = hvcommon.AppendIretq(b)
		case 3:
			b = hvcommon.AppendGSOperand(b, byte(reg), disp)
		case 4:
			b = hvcommon.AppendMovToGS(b, reg, disp)
		case 5:
			b = hvcommon.AppendMovFromGS(b, reg, disp)
		default:
			b = hvcommon.AppendPushGS(b, disp)
		}
		p("app %d %d %d => %s", kind, reg, disp, hex.EncodeToString(b))
	}
	for _, n := range []uint64{0, 1, 511, 512, 513, 262144, 1 << 27, 1 << 30, 123456789} {
		p("reserve %d => %d", n, hvcommon.ReserveForMap(n))
	}

	p("sysregs %d %d %d %d %d %d %d %d %d", hvcommon.SysRegSPEL0, hvcommon.SysRegELREL1, hvcommon.SysRegSPSREL1, hvcommon.SysRegTPIDREL0,
		hvcommon.SysRegFAREL1, hvcommon.SysRegESREL1, hvcommon.SysRegFPSR, hvcommon.SysRegFPCR, hvcommon.SysRegTTBR0EL1)
	for i := 0; i < 20; i++ {
		a := [5]uint32{uint32(r.IntN(4)), uint32(r.IntN(8)), uint32(r.IntN(16)), uint32(r.IntN(16)), uint32(r.IntN(8))}
		p("sysreg %d %d %d %d %d => %d", a[0], a[1], a[2], a[3], a[4], hvcommon.MakeSysReg(a[0], a[1], a[2], a[3], a[4]))
	}
	encs := []string{"HVC", "BRK", "MRS", "MSR", "MOVZShift", "MOVZW", "MOVK", "MOVReg", "BR", "BLR", "B", "CBZ", "TBZ", "TBNZ",
		"STPX", "LDPX", "STPQ", "LDPQ", "STRX", "LDRX", "STRW", "LDRW", "STPXSP", "LDRWSP"}
	for i := 0; i < 400; i++ {
		name := encs[i%len(encs)]
		a, b, c := r.IntN(32), r.IntN(64), 0
		switch r.IntN(4) {
		case 0:
			c = (r.IntN(256) - 128) * 8
		case 1:
			c = (r.IntN(2048) - 1024) * 4
		case 2:
			c = r.IntN(40000) - 4000
		default:
			c = []int{0, 8, 16, 504, 512, -512, -520, 1008, 1024, 32760, 32768, 16380, 16384, 4, 12}[r.IntN(15)]
		}
		imm := uint16(r.Uint32())
		sr := hvcommon.MakeSysReg(uint32(r.IntN(4)), uint32(r.IntN(8)), uint32(r.IntN(16)), uint32(r.IntN(16)), uint32(r.IntN(8)))
		shift := []int{0, 16, 32, 48}[r.IntN(4)]
		out := hvPanic(func() string {
			var v uint32
			switch name {
			case "HVC":
				v = hvcommon.HVC(imm)
			case "BRK":
				v = hvcommon.BRK(imm)
			case "MRS":
				v = hvcommon.MRS(a, sr)
			case "MSR":
				v = hvcommon.MSR(sr, a)
			case "MOVZShift":
				v = hvcommon.MOVZShift(a, imm, shift)
			case "MOVZW":
				v = hvcommon.MOVZW(a, imm)
			case "MOVK":
				v = hvcommon.MOVK(a, imm, shift)
			case "MOVReg":
				v = hvcommon.MOVReg(a, b%32)
			case "BR":
				v = hvcommon.BR(a)
			case "BLR":
				v = hvcommon.BLR(a)
			case "B":
				v = hvcommon.B(c * 97)
			case "CBZ":
				v = hvcommon.CBZ(a, c)
			case "TBZ":
				v = hvcommon.TBZ(a, b, c)
			case "TBNZ":
				v = hvcommon.TBNZ(a, b, c)
			case "STPX":
				v = hvcommon.STPX(a, b%32, (a+1)%32, c)
			case "LDPX":
				v = hvcommon.LDPX(a, b%32, (a+1)%32, c)
			case "STPQ":
				v = hvcommon.STPQ(a, b%32, (a+1)%32, c)
			case "LDPQ":
				v = hvcommon.LDPQ(a, b%32, (a+1)%32, c)
			case "STRX":
				v = hvcommon.STRX(a, b%32, c)
			case "LDRX":
				v = hvcommon.LDRX(a, b%32, c)
			case "STRW":
				v = hvcommon.STRW(a, b%32, c)
			case "LDRW":
				v = hvcommon.LDRW(a, b%32, c)
			case "STPXSP":
				v = hvcommon.STPXSP(a, b%32, c)
			default:
				v = hvcommon.LDRWSP(a, c)
			}
			return fmt.Sprint(v)
		})
		p("enc %s %d %d %d %d %d %d => %s", name, a, b, c, imm, sr, shift, out)
	}
	for i := 0; i < 20; i++ {
		rd, v := r.IntN(32), pick()
		mc := hvcommon.MovConst(rd, v)
		p("movconst %d %d => %s %s", rd, v, hvWords(mc[:]), hvWords(hvcommon.MovConstCompact(rd, v)))
	}
	ecs := []uint64{0x00, 0x01, 0x07, 0x0E, 0x15, 0x16, 0x18, 0x20, 0x22, 0x24, 0x26, 0x2C, 0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x3C, 0x3F}
	for i := 0; i < 200; i++ {
		ec := ecs[i%len(ecs)]
		iss := uint64(r.Uint32()) & 0x1FFFFFF
		if r.IntN(2) == 0 {
			iss = iss&^0x3F | []uint64{0x04, 0x05, 0x07, 0x08, 0x09, 0x0B, 0x0D, 0x0F, 0x10, 0x21, 0x30}[r.IntN(11)]
		}
		esr := ec<<26 | iss
		far, pc, sp := pick(), pick(), pick()
		kind, sig, at := hvcommon.DecodeA64SyncException(esr, far, pc, sp)
		ss := "-"
		if sig != nil {
			ss = fmt.Sprintf("%d/%d/%d", sig.Signo, sig.Code, sig.Addr())
		}
		p("esr %d %d %d %d => %d %s %s %d %d %d %s", esr, far, pc, sp, kind, ss, hvAccess(at), hvcommon.ESREC(esr), hvcommon.ESRFSC(esr),
			hvcommon.UntagA64UserAddr(far), hvAccess(hvcommon.ESRAccessType(esr)))
	}
	for i := 0; i < 16; i++ {
		o := hvcommon.A64StubOptions{
			SpillFP:         i&1 != 0,
			OffVRegs:        0x200,
			OffFPSR:         0x400,
			OffFPCR:         0x408,
			WriteExitReason: i&2 != 0,
			OffExitReason:   0x130,
			ExitException:   uint16(r.IntN(8)),
			ReloadTTBR0:     i&4 != 0,
			OffRoot:         0x418,
			OffFlags:        0x420,
		}
		if i&8 != 0 {
			o.ExitLoadAddress = pick() &^ 7
		}
		page, exitOff, reloadOff, reloadEnd := hvcommon.BuildA64VectorPage(o)
		sum := sha256.Sum256(page)
		p("page %t %t %d %t %d => %s %d %d %d", o.SpillFP, o.WriteExitReason, o.ExitException, o.ReloadTTBR0, o.ExitLoadAddress,
			hex.EncodeToString(sum[:]), exitOff, reloadOff, reloadEnd)
	}
	for _, ips := range []uint64{0, 1, 2, 5, 7} {
		p("tcr %d => %d", ips, hvcommon.TCR(ips))
	}
	keys := []uint32{hvcommon.KeyMIDR, hvcommon.KeyMPIDR, hvcommon.KeyREVIDR, hvcommon.KeyIDAA64PFR0, hvcommon.KeyIDAA64PFR1,
		hvcommon.KeyIDAA64DFR0, hvcommon.KeyIDAA64ISAR0, hvcommon.KeyIDAA64ISAR1, hvcommon.KeyIDAA64MMFR0, hvcommon.KeyIDAA64MMFR1,
		hvcommon.KeyIDAA64MMFR2, hvcommon.KeyCTREL0, hvcommon.KeyDCZIDEL0, hvcommon.KeyCNTPCT, hvcommon.KeyCNTVCT}
	custom := hvcommon.IDRegisters{MIDR: hvcommon.HVFMIDREL1, PFR0: ^uint64(0), ISAR0: ^uint64(0), ISAR1: ^uint64(0), MMFR2: ^uint64(0),
		Counter: func() uint64 { return 42 }}
	for i := 0; i < 120; i++ {
		var esr uint64
		if i < 2*len(keys) {
			k := keys[i%len(keys)]
			op0, op1, crn, crm, op2 := uint64(k>>14&3), uint64(k>>11&7), uint64(k>>7&15), uint64(k>>3&15), uint64(k&7)
			esr = op0<<20 | op2<<17 | op1<<14 | crn<<10 | uint64(r.IntN(32))<<5 | crm<<1 | uint64(r.IntN(2))
		} else {
			esr = uint64(r.Uint32()) & 0x1FFFFFF
			if r.IntN(2) == 0 {
				esr = esr&^(3<<20|7<<14|15<<10) | 3<<20
			}
		}
		iss := hvcommon.DecodeSysRegISS(esr)
		ids := hvcommon.DefaultIDRegisters()
		if i%2 == 1 {
			ids = custom
		}
		v, ok := ids.EmulateSysRegRead(iss)
		p("iss %d %d => %t %d %d %d %d %d %d %d %d %t", esr, i%2, iss.Read, iss.Rt, iss.Op0, iss.Op1, iss.CRn, iss.CRm, iss.Op2, iss.Key(), v, ok)
	}
	for i := 0; i < 40; i++ {
		insn := r.Uint32()
		if i%2 == 0 {
			insn = 0xd5300000 | insn&0xfffff
		}
		iss, ok := hvcommon.DecodeMRSSysRegISS(insn)
		p("mrs %d => %t %t %d %d %d %d %d %d", insn, ok, iss.Read, iss.Rt, iss.Op0, iss.Op1, iss.CRn, iss.CRm, iss.Op2)
	}
}
