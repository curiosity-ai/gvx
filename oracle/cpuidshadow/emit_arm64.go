//go:build ignore

package main

import (
	"bytes"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Golden format of arm64.txt: one record per line, fields separated by
// spaces. Per FeatureSet: "case <name>", result lines, "end".

// platformMIDR is the MIDR_EL1 hook of cpuinfo_xplat_arm64.go.
func platformMIDR() uint64 { return 0x610f0000 }

type armCase struct {
	name string
	fs   FeatureSet
}

func cases() []armCase {
	cs := []armCase{
		{"zero", FeatureSet{}},
		{"cortex-a53", FeatureSet{hwCap: hwCap{hwCap1: armv80HWCap1 | HWCAP_EVTSTRM | HWCAP_CPUID}, cpuFreqMHz: 38.4, cpuImplHex: 0x41, cpuArchDec: 8, cpuVarHex: 0, cpuPartHex: 0xd03, cpuRevDec: 4}},
		{"cortex-a55", FeatureSet{hwCap: hwCap{hwCap1: armv82HWCap1 | HWCAP_EVTSTRM, hwCap2: HWCAP2_DCPODP}, cpuFreqMHz: 48, cpuImplHex: 0x41, cpuArchDec: 8, cpuVarHex: 2, cpuPartHex: 0xd05, cpuRevDec: 0}},
		{"apple-m1", FeatureSet{hwCap: hwCap{hwCap1: 0xffffffff &^ HWCAP_SVE, hwCap2: 0x3ff1ff}, cpuFreqMHz: 48, cpuImplHex: 0x61, cpuArchDec: 8, cpuVarHex: 1, cpuPartHex: 0x22, cpuRevDec: 1}},
		{"raspberry-pi4", FeatureSet{hwCap: hwCap{hwCap1: HWCAP_FP | HWCAP_ASIMD | HWCAP_EVTSTRM | HWCAP_CRC32 | HWCAP_CPUID}, cpuFreqMHz: 108, cpuImplHex: 0x41, cpuArchDec: 8, cpuPartHex: 0xd08, cpuRevDec: 3}},
		{"wide", FeatureSet{hwCap: hwCap{hwCap1: ^uint64(0), hwCap2: ^uint64(0)}, cpuFreqMHz: 1234.5678, cpuImplHex: 0x1ff, cpuArchDec: 0x1234, cpuVarHex: 0x1ff, cpuPartHex: 0x12345, cpuRevDec: 0x1ff}},
	}
	r := rand.New(rand.NewPCG(61, 62))
	for i := 0; i < 12; i++ {
		h1 := r.Uint64()
		if i%3 == 0 {
			h1 &= 0xffffffff
		}
		if i%4 == 1 {
			h1 |= armv80HWCap1
		}
		if i%4 == 2 {
			h1 |= armv82HWCap1
		}
		fs := FeatureSet{
			hwCap:      hwCap{hwCap1: h1, hwCap2: r.Uint64() >> r.IntN(40)},
			cpuFreqMHz: float64(r.IntN(1<<20)) / 64,
			cpuImplHex: r.Uint64() >> r.IntN(64),
			cpuArchDec: r.Uint64() >> r.IntN(64),
			cpuVarHex:  r.Uint64() >> r.IntN(64),
			cpuPartHex: r.Uint64() >> r.IntN(64),
			cpuRevDec:  r.Uint64() >> r.IntN(64),
		}
		cs = append(cs, armCase{fmt.Sprintf("random%d", i), fs})
	}
	return cs
}

func dumpFS(fs FeatureSet) string {
	return fmt.Sprintf("%x %x %x %x %x %x %x %x", fs.hwCap.hwCap1, fs.hwCap.hwCap2, math.Float64bits(fs.cpuFreqMHz),
		fs.cpuImplHex, fs.cpuArchDec, fs.cpuVarHex, fs.cpuPartHex, fs.cpuRevDec)
}

func sortedInts(fs map[Feature]struct{}) string {
	var ints []int
	for f := range fs {
		ints = append(ints, int(f))
	}
	slices.Sort(ints)
	if len(ints) == 0 {
		return "."
	}
	var b []string
	for _, i := range ints {
		b = append(b, fmt.Sprint(i))
	}
	return strings.Join(b, ",")
}

func randomIDRegs(r *rand.Rand) GuestIDRegisters {
	// Bias fields toward small values so that every rule fires both ways.
	reg := func() uint64 {
		var v uint64
		for shift := 0; shift < 64; shift += 4 {
			f := uint64(r.IntN(3))
			if r.IntN(8) == 0 {
				f = uint64(r.IntN(16))
			}
			v |= f << shift
		}
		return v
	}
	return GuestIDRegisters{PFR0: reg(), ISAR0: reg(), ISAR1: reg(), MMFR2: reg()}
}

func reportCase(c armCase, next armCase) {
	fs := c.fs
	emit("case %s", c.name)
	emit("in %s", dumpFS(fs))
	var has []string
	for f := Feature(0); f < 70; f++ {
		if fs.HasFeature(f) {
			has = append(has, fmt.Sprint(int(f)))
		}
	}
	emit("has %s", strings.Join(has, ","))
	emit("flags %q", fs.FlagString())
	emit("names %q", strings.Join(fs.FeatureNames(), " "))
	emit("mask %s", fs.FeatureMaskString())
	size, align := fs.ExtendedStateSize()
	emit("misc %x %x %t %d %d %x", fs.AllowedHWCap1(), fs.AllowedHWCap2(), fs.HasPointerAuth(), size, align, math.Float64bits(fs.CPUFreqMHz()))
	emit("sig %d %d %d %d %d", fs.CPUImplementer(), fs.CPUArchitecture(), fs.CPUVariant(), fs.CPUPartnum(), fs.CPURevision())
	for _, a := range []struct {
		cpu, n uint
		freq   float64
	}{{0, 1, 0}, {3, 8, 48}, {7, 16, 99.995}, {1, 2, 2.125}} {
		var b bytes.Buffer
		fs.WriteCPUInfoTo(a.cpu, a.n, a.freq, &b)
		emit("cpuinfo %d %d %x %q", a.cpu, a.n, math.Float64bits(a.freq), b.String())
	}
	for _, name := range ProfileNames() {
		p, _ := LookupProfile(name)
		r, err := fs.RestrictToProfile(p)
		if err != nil {
			emit("profile %s %s", name, errString(err))
		} else {
			emit("profile %s %s", name, dumpFS(r))
		}
	}
	_, err := fs.RestrictToProfile(Profile{})
	emit("profile - %s", errString(err))
	r := rand.New(rand.NewPCG(uint64(len(c.name)), 9))
	for i := 0; i < 3; i++ {
		regs := randomIDRegs(r)
		emit("guestid %x %x %x %x %s", regs.PFR0, regs.ISAR0, regs.ISAR1, regs.MMFR2, dumpFS(fs.RestrictToGuestIDRegisters(regs)))
	}
	emit("subtract %s %s", next.name, sortedInts(fs.Subtract(next.fs)))
	emit("compat %s %s", next.name, errString(fs.checkCompatible(next.fs)))
	_, err = fs.Intersect(map[Feature]struct{}{ARM64FeatureFP: {}})
	emit("intersect %s", errString(err))
	emit("fixed %s", dumpFS(fs.Fixed()))
	emit("unset %s", dumpFS(fs.UnsetFSGSBASE()))
	emit("end")
}

func emitFeatures() {
	for f := Feature(0); f < 70; f++ {
		g, ok := FeatureFromString(f.String())
		emit("feat %d %s %d %t", int(f), f.String(), int(g), ok)
	}
	for _, s := range []string{"", "FP", "fp", "sve2", "asimd "} {
		g, ok := FeatureFromString(s)
		emit("fromstring %q %d %t", s, int(g), ok)
	}
	var all []string
	for _, f := range AllFeatures() {
		all = append(all, fmt.Sprint(int(f)))
	}
	emit("all %s", strings.Join(all, ","))
	emit("numblocks %d", numBlocks)
	for _, names := range [][]string{nil, {"fp", "", "flagm", "sve"}, {"fp", "paca"}} {
		blocks, err := FeatureMaskFromNames(names)
		str, err2 := FeatureMaskStringFromNames(names)
		emit("maskfromnames %q %v %s %q %s", strings.Join(names, "|"), blocks, errString(err), str, errString(err2))
	}
	emit("profiles %s %s", strings.Join(ProfileNames(), ","), PortableProfileName)
	for _, name := range []string{"portable", "armv8.0", "armv8.1", "armv8.2", "armv8.3", "x86-64-v2", ""} {
		p, ok := LookupProfile(name)
		emit("lookup %q %q %t", name, p.Name(), ok)
	}
}

func emitPure() {
	r := rand.New(rand.NewPCG(71, 72))
	fixed := []GuestIDRegisters{
		{},
		{PFR0: 0xff << 16},
		{PFR0: 0x11 << 16, ISAR0: ^uint64(0), ISAR1: ^uint64(0), MMFR2: ^uint64(0)},
		{PFR0: 0x1 << 48, ISAR0: 0x0221100110212120, ISAR1: 0x0000000001211122, MMFR2: 0x1 << 32},
	}
	for i := 0; i < 40; i++ {
		var regs GuestIDRegisters
		if i < len(fixed) {
			regs = fixed[i]
		} else {
			regs = randomIDRegs(r)
		}
		feats := featuresFromIDRegisters([idRegCount]uint64{regs.PFR0, regs.ISAR0, regs.ISAR1, regs.MMFR2})
		var names []string
		for n, ok := range feats {
			if ok {
				names = append(names, n)
			}
		}
		slices.Sort(names)
		c := hwcapFromFeatures(feats)
		emit("idregs %x %x %x %x %s %x %x", regs.PFR0, regs.ISAR0, regs.ISAR1, regs.MMFR2, strings.Join(names, ","), c.hwCap1, c.hwCap2)
	}
	for i := 0; i < 16; i++ {
		midr := r.Uint64()
		if i == 0 {
			midr = 0x610f0000
		}
		f := decodeMIDR(midr)
		cntfrq := r.Uint64() >> r.IntN(64)
		if i < 3 {
			cntfrq = []uint64{24000000, 19200000, 1}[i]
		}
		var fs FeatureSet
		setCPUInfo(&fs, midr, cntfrq)
		emit("midr %x %x %x %x %x %x %x %s", midr, f.implementer, f.variant, f.part, f.revision, cntfrq, math.Float64bits(bogoMIPS(cntfrq)), dumpFS(fs))
	}
}

func emitCPUInfo(tmp string) {
	texts := []string{
		"processor\t: 0\nBogoMIPS\t: 48.00\nFeatures\t: fp asimd\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x0\nCPU part\t: 0xd03\nCPU revision\t: 4\n",
		"BogoMIPS : 1_2.5\nCPU implementer : 65\nCPU architecture : 0b1000\nCPU variant : 0o7\nCPU part : 0xd0_3\nCPU revision : 017\n",
		"BogoMIPS\nCPU implementer\nCPU architecture\nCPU variant\nCPU part\nCPU revision\n",
		"BogoMIPS: x\nCPU implementer: 0x\nCPU architecture: -1\nCPU variant: 18446744073709551616\nCPU part: 08\nCPU revision: \n",
		"BogoMIPS: 1e400\nCPU implementer: 0x41:12\nCPU revision: +1\n",
		"BogoMIPS: 50\r\nCPU part: 0XD4C \n",
		"",
		"CPU part CPU revision: 7\n",
	}
	p := filepath.Join(tmp, "cpuinfo")
	cpuinfoPath = p
	for _, t := range texts {
		if err := os.WriteFile(p, []byte(t), 0o644); err != nil {
			panic(err)
		}
		hostFeatureSet = FeatureSet{cpuFreqMHz: -1, cpuImplHex: 99, cpuArchDec: 99, cpuVarHex: 99, cpuPartHex: 99, cpuRevDec: 99}
		initCPUInfo()
		emit("cpuinfofile %q %s", t, dumpFS(hostFeatureSet))
		emitLogs()
	}
	cpuinfoPath = filepath.Join(tmp, "missing")
	hostFeatureSet = FeatureSet{}
	initCPUInfo()
	emit("cpuinfofile missing %s", dumpFS(hostFeatureSet))
	takeLogs()
}

func emitArch(tmp string) {
	takeLogs() // Drop messages from package initialization.
	emitFeatures()
	emitPure()
	emitReadHWCap(tmp)
	emitCPUInfo(tmp)
	cs := cases()
	for i, c := range cs {
		reportCase(c, cs[(i+1)%len(cs)])
	}
}
