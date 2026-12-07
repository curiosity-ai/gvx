//go:build ignore

package main

import (
	"bytes"
	"cmp"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Golden format of amd64.txt (one record per line, fields separated by
// spaces). A Static prints as space-free "eax:ecx=a,b,c,d" entries joined by
// ";", sorted by input, in hex; "-" is the empty Static.
//
//	host <name> <xsaveSize> <maxXsaveSize> <tileCfgSize> <tileDataSize> <tileDataOffset>
//	feat <n> <String> <FeatureFromString(String)> <ok>
//	...per case: "case <name>" followed by result lines, ended by "end".

// hostXsave holds the package variables that native CPUID fills.
type hostXsave struct {
	name                                                     string
	size, maxSize, tileCfgSize, tileDataSize, tileDataOffset uint32
}

var (
	// hostAMX is an AMX host: TILEDATA lies at the end of the XSAVE area.
	hostAMX = hostXsave{"amx", 11008, 11008, 64, 8192, 2816}
	// hostPlain is a host without AMX.
	hostPlain = hostXsave{"plain", 2696, 2696, 0, 0, 0}
)

func useHost(h hostXsave) {
	xsaveSize, maxXsaveSize = h.size, h.maxSize
	amxTileCfgSize, amxTileDataSize, amxTileDataOffset = h.tileCfgSize, h.tileDataSize, h.tileDataOffset
}

func dump(s Static) string {
	if len(s) == 0 {
		return "-"
	}
	ins := make([]In, 0, len(s))
	for in := range s {
		ins = append(ins, in)
	}
	slices.SortFunc(ins, func(a, b In) int {
		return cmp.Or(cmp.Compare(a.Eax, b.Eax), cmp.Compare(a.Ecx, b.Ecx))
	})
	parts := make([]string, len(ins))
	for i, in := range ins {
		o := s[in]
		parts[i] = fmt.Sprintf("%x:%x=%x,%x,%x,%x", in.Eax, in.Ecx, o.Eax, o.Ebx, o.Ecx, o.Edx)
	}
	return strings.Join(parts, ";")
}

// dumpFS prints the Static of fs and its HWCAP2.
func dumpFS(fs FeatureSet) string {
	return fmt.Sprintf("%s %x", dump(fs.Function.(Static)), fs.hwCap.hwCap2)
}

func (s Static) clone() Static {
	c := make(Static, len(s))
	for k, v := range s {
		c[k] = v
	}
	return c
}

// wrapped is a Function that is not a Static, so saveFunction converts it.
type wrapped struct{ s Static }

func (w wrapped) Query(in In) Out { return w.s.Query(in) }

var (
	genuineIntelRegs = Out{Ebx: 0x756e6547, Ecx: 0x6c65746e, Edx: 0x49656e69}
	authenticAMDRegs = Out{Ebx: 0x68747541, Ecx: 0x444d4163, Edx: 0x69746e65}
)

func vendorLeaf(max uint32, v Out) Out {
	v.Eax = max
	return v
}

func skylake() Static {
	return Static{
		{Eax: 0}:           vendorLeaf(0x16, genuineIntelRegs),
		{Eax: 1}:           {Eax: 0x50654, Ebx: 0x00100800, Ecx: 0x7ffefbff, Edx: 0xbfebfbff},
		{Eax: 2}:           {Eax: 0x76036301, Ebx: 0xf0b5ff, Edx: 0xc30000},
		{Eax: 4, Ecx: 0}:   {Eax: 0x1c004121, Ebx: 0x01c0003f, Ecx: 0x3f},
		{Eax: 4, Ecx: 1}:   {Eax: 0x1c004122, Ebx: 0x01c0003f, Ecx: 0x3f},
		{Eax: 4, Ecx: 2}:   {Eax: 0x1c004143, Ebx: 0x03c0003f, Ecx: 0x3ff},
		{Eax: 4, Ecx: 3}:   {Eax: 0x1c03c163, Ebx: 0x0280003f, Ecx: 0xdfff, Edx: 4},
		{Eax: 7}:           {Ebx: 0xd39ffffb, Ecx: 0x8, Edx: 0xbc002400},
		{Eax: 0xd}:         {Eax: 0x2ff, Ebx: 0xa88, Ecx: 0xa88},
		{Eax: 0xd, Ecx: 1}: {Eax: 0xf, Ebx: 0xa08},
		{Eax: 0xd, Ecx: 2}: {Eax: 0x100, Ebx: 0x240},
		{Eax: 0xd, Ecx: 3}: {Eax: 0x40, Ebx: 0x3c0},
		{Eax: 0xd, Ecx: 4}: {Eax: 0x40, Ebx: 0x400},
		{Eax: 0xd, Ecx: 5}: {Eax: 0x40, Ebx: 0x440},
		{Eax: 0xd, Ecx: 6}: {Eax: 0x200, Ebx: 0x480},
		{Eax: 0xd, Ecx: 7}: {Eax: 0x400, Ebx: 0x680},
		{Eax: 0xd, Ecx: 8}: {Eax: 0x80, Ecx: 1},
		{Eax: 0xd, Ecx: 9}: {Eax: 0x8, Ebx: 0xa80},
		{Eax: 0x80000000}:  {Eax: 0x80000008},
		{Eax: 0x80000001}:  {Ecx: 0x121, Edx: 0x2c100800},
		{Eax: 0x80000002}:  {Eax: 0x65746e49, Ebx: 0x2952286c, Ecx: 0x6f655820, Edx: 0x2952286e},
		{Eax: 0x80000003}:  {Eax: 0x6f725020, Ebx: 0x73736563, Ecx: 0x4020726f, Edx: 0x302e3220},
		{Eax: 0x80000004}:  {Eax: 0x7a484730},
		{Eax: 0x80000006}:  {Ecx: 0x01006040},
		{Eax: 0x80000008}:  {Eax: 0x302e},
	}
}

func zen3() Static {
	return Static{
		{Eax: 0}:           vendorLeaf(0x10, authenticAMDRegs),
		{Eax: 1}:           {Eax: 0x00a00f11, Ebx: 0x00800800, Ecx: 0x7ef8320b, Edx: 0x178bfbff},
		{Eax: 7}:           {Ebx: 0x219c97a9, Ecx: 0x0040069c, Edx: 0x10},
		{Eax: 0xd}:         {Eax: 0x207, Ebx: 0x988, Ecx: 0x988},
		{Eax: 0xd, Ecx: 1}: {Eax: 0xf, Ebx: 0x348},
		{Eax: 0xd, Ecx: 2}: {Eax: 0x100, Ebx: 0x240},
		{Eax: 0xd, Ecx: 9}: {Eax: 0x40, Ebx: 0x980},
		{Eax: 0x80000000}:  {Eax: 0x80000023, Ebx: authenticAMDRegs.Ebx, Ecx: authenticAMDRegs.Ecx, Edx: authenticAMDRegs.Edx},
		{Eax: 0x80000001}:  {Eax: 0xa00f11, Ecx: 0x75c237ff, Edx: 0x2fd3fbff},
		{Eax: 0x80000005}:  {Eax: 0xff40ff40, Ebx: 0xff40ff40, Ecx: 0x20080140, Edx: 0x20080140},
		{Eax: 0x80000006}:  {Eax: 0x48002200, Ebx: 0x68004200, Ecx: 0x02006140, Edx: 0x01009140},
		{Eax: 0x80000008}:  {Eax: 0x3030, Ebx: 0x111ef657, Ecx: 0x501f},
		{Eax: 0x8000001f}:  {Eax: 0x1, Ebx: 0x0000016f},
	}
}

// sapphireAMX is an Intel host that reports AMX, so normalize has work to do.
func sapphireAMX() Static {
	s := skylake()
	s[In{Eax: 1}] = Out{Eax: 0x806f8, Ebx: 0x00100800, Ecx: 0x7ffefbff, Edx: 0xbfebfbff}
	s[In{Eax: 7}] = Out{Eax: 1, Ebx: 0xf3bfbfff, Ecx: 0x1b417fde, Edx: 0xffd94412}
	s[In{Eax: 7, Ecx: 1}] = Out{Eax: 0x1c30}
	s[In{Eax: 0xd}] = Out{Eax: 0x602e7, Ebx: 0x2b00, Ecx: 0x2b00}
	s[In{Eax: 0xd, Ecx: 1}] = Out{Eax: 0x1f, Ebx: 0x2b00}
	s[In{Eax: 0xd, Ecx: 17}] = Out{Eax: 64, Ebx: 0xac0}
	s[In{Eax: 0xd, Ecx: 18}] = Out{Eax: 0x2000, Ebx: 0xb00}
	return s
}

// amxNotLast reports AMX components whose TILEDATA does not end the area.
func amxNotLast() Static {
	s := sapphireAMX()
	s[In{Eax: 0xd}] = Out{Eax: 0x602e7, Ebx: 0x3000, Ecx: 0x3100}
	s[In{Eax: 0xd, Ecx: 18}] = Out{Eax: 0x2000, Ebx: 0xa00}
	return s
}

// The feature lists below repeat profile_xplat_amd64_test.go.
var ring0HostExtras = []Feature{
	X86FeatureDE, X86FeaturePSE, X86FeatureMSR, X86FeaturePAE, X86FeatureMCE, X86FeatureAPIC,
	X86FeatureSEP, X86FeatureMTRR, X86FeaturePGE, X86FeatureMCA, X86FeaturePAT, X86FeaturePSE36,
}

var westmereFeatures = slices.Concat(ring0HostExtras, x8664V2, []Feature{X86FeatureVME, X86FeatureHTT})

var nehalemFeatures = slices.DeleteFunc(slices.Clone(westmereFeatures), func(f Feature) bool {
	return f == X86FeatureAES || f == X86FeaturePCLMULDQ
})

var excavatorFeatures = slices.DeleteFunc(slices.Concat(ring0HostExtras, x8664V3), func(f Feature) bool {
	return f == X86FeatureRDRAND
})

var sapphireRapidsFeatures = slices.Concat(ring0HostExtras, x8664V3, []Feature{
	X86FeatureVME, X86FeatureHTT, X86FeatureHypervisor, X86FeatureERMS, X86FeatureFSGSBase,
	X86FeatureSHA, X86FeatureAVX512F, X86FeatureAVX512DQ, X86FeatureAVX512CD, X86FeatureAVX512BW,
	X86FeatureAVX512VL, X86FeatureAVX512_BF16, X86FeatureXSAVEOPT, X86FeatureXSAVEC, X86FeatureXSAVES,
})

// syntheticHost repeats the helper of profile_xplat_amd64_test.go but
// returns the Static before ToFeatureSet.
func syntheticHost(xcr0 uint64, features []Feature) Static {
	s := Static{
		In{Eax: uint32(vendorID)}:    {Eax: uint32(xSaveInfo), Ebx: 0x756e6547, Ecx: 0x6c65746e, Edx: 0x49656e69},
		In{Eax: uint32(featureInfo)}: {Eax: 0x806f8, Ebx: 8 << 8},
	}
	if xcr0 != 0 {
		s[In{Eax: uint32(xSaveInfo)}] = Out{Eax: uint32(xcr0), Ebx: 2696, Ecx: 2696}
		s[In{Eax: uint32(xSaveInfo), Ecx: 2}] = Out{Eax: 256, Ebx: 576}
		for _, c := range []struct{ component, size, offset uint32 }{{5, 64, 1088}, {6, 512, 1152}, {7, 1024, 1664}} {
			if xcr0&(1<<c.component) != 0 {
				s[In{Eax: uint32(xSaveInfo), Ecx: c.component}] = Out{Eax: c.size, Ebx: c.offset}
			}
		}
	}
	for _, f := range features {
		s.Add(f)
	}
	return s
}

// randomStatic returns a Static with random registers in every leaf that
// FeatureSet reads.
func randomStatic(r *rand.Rand) Static {
	s := make(Static)
	vendors := []Out{genuineIntelRegs, authenticAMDRegs, {Ebx: r.Uint32(), Ecx: r.Uint32(), Edx: r.Uint32()}}
	s[In{Eax: 0}] = vendorLeaf([]uint32{0xd, 0x16, 1, r.Uint32()}[r.IntN(4)], vendors[r.IntN(len(vendors))])
	l1 := Out{Eax: r.Uint32(), Ebx: r.Uint32(), Ecx: r.Uint32(), Edx: r.Uint32()}
	if r.IntN(2) == 0 {
		l1.Ecx |= 1 << 26
	} else {
		l1.Ecx &^= 1 << 26
	}
	s[In{Eax: 1}] = l1
	s[In{Eax: 2}] = Out{Eax: r.Uint32(), Ebx: r.Uint32()}
	line := (l1.Ebx >> 8) & 0xff * 8
	for i := uint32(0); i < uint32(r.IntN(5)); i++ {
		o := Out{Eax: r.Uint32()&^0xf | uint32(1+r.IntN(3)), Ebx: r.Uint32(), Ecx: r.Uint32(), Edx: r.Uint32()}
		if r.IntN(3) != 0 {
			o.Ebx = o.Ebx&^0xfff | (line-1)&0xfff
		}
		s[In{Eax: 4, Ecx: i}] = o
	}
	s[In{Eax: 7}] = Out{Eax: uint32(r.IntN(3)), Ebx: r.Uint32(), Ecx: r.Uint32(), Edx: r.Uint32()}
	if r.IntN(2) == 0 {
		s[In{Eax: 7, Ecx: 1}] = Out{Eax: r.Uint32(), Ebx: r.Uint32()}
	}
	for i := uint32(0); i < 20; i++ {
		if i < 2 || r.IntN(3) == 0 {
			s[In{Eax: 0xd, Ecx: i}] = Out{Eax: r.Uint32(), Ebx: r.Uint32() & 0x3fff, Ecx: r.Uint32() & 0x3fff, Edx: r.Uint32() & 3}
		}
	}
	s[In{Eax: 0x80000000}] = Out{Eax: []uint32{0x80000000, 0x80000001, 0x80000008, 0x80000020, r.Uint32()}[r.IntN(5)]}
	for _, l := range []uint32{0x80000001, 0x80000002, 0x80000005, 0x80000006, 0x80000008, 0x8000001f} {
		if r.IntN(4) != 0 {
			s[In{Eax: l}] = Out{Eax: r.Uint32() & (r.Uint32() | 0xffff0000), Ebx: r.Uint32(), Ecx: r.Uint32(), Edx: r.Uint32()}
		}
	}
	return s
}

type x86Case struct {
	name   string
	s      Static
	hwCap2 uint64
}

func cases() []x86Case {
	cs := []x86Case{
		{"skylake", skylake(), 2},
		{"zen3", zen3(), 3},
		{"sapphire-amx", sapphireAMX(), 2},
		{"amx-not-last", amxNotLast(), 0},
		{"westmere", syntheticHost(0, westmereFeatures), 0},
		{"nehalem", syntheticHost(0, nehalemFeatures), 0},
		{"excavator", syntheticHost(XSAVEFeatureX87|XSAVEFeatureSSE|XSAVEFeatureAVX, excavatorFeatures), 0},
		{"sapphire-rapids", syntheticHost(0xe7, sapphireRapidsFeatures), 2},
		{"empty", Static{}, 0},
	}
	r := rand.New(rand.NewPCG(41, 42))
	for i := 0; i < 14; i++ {
		cs = append(cs, x86Case{fmt.Sprintf("random%d", i), randomStatic(r), r.Uint64() & 3})
	}
	return cs
}

// queryProbes are inputs whose ECX normalize must drop or keep.
var queryProbes = []In{
	{Eax: 0, Ecx: 5}, {Eax: 1, Ecx: 1}, {Eax: 2, Ecx: 9}, {Eax: 4, Ecx: 1}, {Eax: 4, Ecx: 9},
	{Eax: 7, Ecx: 1}, {Eax: 7, Ecx: 2}, {Eax: 0xd, Ecx: 1}, {Eax: 0xd, Ecx: 17}, {Eax: 0x80000000, Ecx: 3},
	{Eax: 0x80000001, Ecx: 1}, {Eax: 0x80000004, Ecx: 2}, {Eax: 0x80000008, Ecx: 1}, {Eax: 0x8000001f, Ecx: 4},
	{Eax: 0x40000000}, {Eax: 3, Ecx: 0},
}

func hasList(fs FeatureSet) string {
	var b []string
	for f := Feature(0); f < 10*32; f++ {
		if fs.HasFeature(f) {
			b = append(b, fmt.Sprint(int(f)))
		}
	}
	return strings.Join(b, ",")
}

func xsave(fs FeatureSet) bool { return fs.HasFeature(X86FeatureXSAVE) }

func reportCase(c x86Case, next x86Case) {
	emit("case %s", c.name)
	emit("in %s %x", dump(c.s), c.hwCap2)
	useHost(hostPlain)
	emit("normplain %s", dump(c.s.ToFeatureSet().Function.(Static)))
	useHost(hostAMX)
	fs := c.s.ToFeatureSet()
	fs.hwCap.hwCap2 = c.hwCap2
	emit("norm %s", dump(fs.Function.(Static)))
	emit("has %s", hasList(fs))
	for _, in := range queryProbes {
		o := fs.Query(in)
		emit("query %x:%x %x,%x,%x,%x", in.Eax, in.Ecx, o.Eax, o.Ebx, o.Ecx, o.Edx)
	}
	v := fs.VendorID()
	emit("vendor %x %t %t", v[:], fs.AMD(), fs.Intel())
	emit("sig %d %d %d %d %d %d", fs.ExtendedFamily(), fs.ExtendedModel(), fs.ProcessorType(), fs.Family(), fs.Model(), fs.SteppingID())
	emit("bits %d %d %d", fs.VirtualAddressBits(), fs.PhysicalAddressBits(), fs.CacheLine())
	var caches []Cache
	if msg := catch(func() { caches = fs.Caches() }); msg != "" {
		emit("caches panic %q", msg)
	} else {
		var b []string
		for _, c := range caches {
			b = append(b, fmt.Sprintf("%d/%d/%t/%d/%d/%d/%t/%t/%t", c.Level, c.Type, c.FullyAssociative, c.Partitions, c.Ways, c.Sets, c.InvalidateHierarchical, c.Inclusive, c.DirectMapped))
		}
		emit("caches %d %s", len(caches), strings.Join(b, " "))
	}
	size, align := fs.ExtendedStateSize()
	emit("xstate %d %d %x %t %t %t %t", size, align, fs.ValidXCR0Mask(), fs.UseXsave(), fs.UseXsaveopt(), fs.UseXsavec(), fs.UseFSGSBASE())
	var amx []string
	for _, xcr0 := range []uint64{0, XCR0AmxDataMask, XCR0AmxCfgMask, 7} {
		n := uint(0)
		if fs.UseXsave() {
			n = amxExtendedStateSize(xcr0, xsaveSize, amxTileDataOffset, amxTileDataSize)
		}
		amx = append(amx, fmt.Sprint(n))
	}
	emit("amx %s", strings.Join(amx, " "))
	emit("flags %q", fs.FlagString())
	emit("names %q", strings.Join(fs.FeatureNames(), " "))
	emit("mask %s", fs.FeatureMaskString())
	emit("allowed %x %x", fs.AllowedHWCap1(), fs.AllowedHWCap2())
	for _, a := range []struct {
		cpu, n uint
		freq   float64
	}{{0, 1, 0}, {3, 8, 2100.0625}, {63, 64, 3999.9995}, {1, 2, 1234.56789}} {
		var b bytes.Buffer
		fs.WriteCPUInfoTo(a.cpu, a.n, a.freq, &b)
		emit("cpuinfo %d %d %x %q", a.cpu, a.n, math.Float64bits(a.freq), b.String())
	}

	emit("tostatic %s", pick(c.name+" ToStatic", func() (string, bool) {
		s := fs.ToStatic()
		return dump(s), xsave(FeatureSet{Function: s}) == xsave(fs)
	}))
	emit("fixed %s", pick(c.name+" Fixed", func() (string, bool) {
		r := fs.Fixed()
		return dumpFS(r), xsave(r) == xsave(fs)
	}))
	emit("unset %s", pick(c.name+" UnsetFSGSBASE", func() (string, bool) {
		r := fs.UnsetFSGSBASE()
		return dumpFS(r) + fmt.Sprintf(" %t", r.UseFSGSBASE()), xsave(r) == xsave(fs)
	}))
	for _, rx := range []struct {
		xcr0   uint64
		hidden []Feature
	}{
		{0x7, nil},
		{0x3, []Feature{X86FeatureAVX, X86FeatureAVX2}},
		{0xe7, []Feature{X86FeatureAVX512F}},
		{0x60207, []Feature{X86FeatureAMX_TILE, X86FeatureXSAVEC}},
		{0, nil},
	} {
		var hidden []string
		for _, h := range rx.hidden {
			hidden = append(hidden, fmt.Sprint(int(h)))
		}
		emit("restrictx %x %s %s", rx.xcr0, strings.Join(append(hidden, "."), ","), pick(c.name+" RestrictXSAVE", func() (string, bool) {
			// Removing a block 4 feature sets the XSAVE bit, in Go and in C#.
			want := xsave(fs) || slices.ContainsFunc(rx.hidden, func(f Feature) bool { return f.block() == 4 })
			r := fs.RestrictXSAVE(rx.xcr0, rx.hidden...)
			return dumpFS(r), xsave(r) == want
		}))
	}
	for _, name := range ProfileNames() {
		p, _ := LookupProfile(name)
		emit("profile %s %s", name, pick(c.name+" RestrictToProfile", func() (string, bool) {
			r, err := fs.RestrictToProfile(p)
			if err != nil {
				return errString(err), true
			}
			return dumpFS(r), true
		}))
	}
	_, err := fs.RestrictToProfile(Profile{})
	emit("profile - %s", errString(err))
	rr := rand.New(rand.NewPCG(uint64(len(c.name)), 7))
	for i := 0; i < 3; i++ {
		allowed := make(map[Feature]struct{})
		var list []string
		for _, f := range AllFeatures() {
			if (f == X86FeatureXSAVE && i != 2) || rr.IntN(3) != 0 {
				allowed[f] = struct{}{}
				list = append(list, fmt.Sprint(int(f)))
			}
		}
		emit("intersect %s %s", strings.Join(list, ","), pick(c.name+" Intersect", func() (string, bool) {
			r, err := fs.Intersect(allowed)
			_, ok := allowed[X86FeatureXSAVE]
			return dumpFS(r) + " " + errString(err), xsave(r) == (xsave(fs) && ok)
		}))
		takeLogs()
	}
	nfs := next.s.ToFeatureSet()
	var sub []string
	for f := range fs.Subtract(nfs) {
		sub = append(sub, fmt.Sprint(int(f)))
	}
	emit("subtract %s %s", next.name, sortedInts(sub))
	emit("compat %s %s", next.name, errString(fs.checkCompatible(nfs)))
	emit("compatself %s", errString(fs.checkCompatible(fs)))

	saved := fs.saveFunction()
	emit("save %x", saved)
	var loaded FeatureSet
	loaded.loadFunction(nil, saved)
	emit("load %s", dump(loaded.Function.(Static)))
	emit("savewrapped %s", pick(c.name+" saveFunction", func() (string, bool) {
		w := FeatureSet{Function: wrapped{fs.Function.(Static)}}
		b := w.saveFunction()
		var l FeatureSet
		l.loadFunction(nil, b)
		return fmt.Sprintf("%x", b), xsave(l) == xsave(fs)
	}))
	emit("end")
}

func sortedInts(ss []string) string {
	slices.SortFunc(ss, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
	})
	if len(ss) == 0 {
		return "."
	}
	return strings.Join(ss, ",")
}

// fullStatic has every bit set in each leaf that a Feature uses.
func fullStatic() Static {
	s := make(Static)
	for _, in := range []In{{Eax: 1}, {Eax: 7}, {Eax: 7, Ecx: 1}, {Eax: 0xd, Ecx: 1}, {Eax: 0x80000000}, {Eax: 0x80000001}} {
		s[in] = Out{Eax: ^uint32(0), Ebx: ^uint32(0), Ecx: ^uint32(0), Edx: ^uint32(0)}
	}
	return s
}

func emitFeatures() {
	for f := Feature(0); f < 10*32; f++ {
		g, ok := FeatureFromString(f.String())
		emit("feat %d %s %d %t", int(f), f.String(), int(g), ok)
	}
	for _, f := range []Feature{1000, 1 << 40} {
		emit("feat %d %s", int(f), f.String())
	}
	for _, s := range []string{"", "PNI", "sse3", "pni ", "[0x10?]", "avx512_fp16"} {
		g, ok := FeatureFromString(s)
		emit("fromstring %q %d %t", s, int(g), ok)
	}
	var all []string
	for _, f := range AllFeatures() {
		all = append(all, fmt.Sprint(int(f)))
	}
	emit("all %s", strings.Join(all, ","))
	emit("numblocks %d", numBlocks)
	for _, names := range [][]string{
		nil,
		{"fpu", "", "avx2", "avx512_bf16"},
		{"pni", "pni", "3dnow"},
		{"fpu", "bogus\t\"x\\", "avx"},
		{"osxsave", "\x01\x7f"},
	} {
		blocks, err := FeatureMaskFromNames(names)
		str, err2 := FeatureMaskStringFromNames(names)
		emit("maskfromnames %q %v %s %q %s", strings.Join(names, "|"), blocks, errString(err), str, errString(err2))
	}
	emit("profiles %s %s", strings.Join(ProfileNames(), ","), PortableProfileName)
	for _, name := range []string{"portable", "x86-64-v2", "x86-64-v3", "x86-64-v4", "armv8.0", ""} {
		p, ok := LookupProfile(name)
		emit("lookup %q %q %t", name, p.Name(), ok)
	}
	full := fullStatic()
	for _, f := range append(AllFeatures(), 16, 2*32+2, 6*32+0, 7*32+0, 8*32+0, 9*32) {
		a := make(Static).Add(f)
		rm := full.clone().Remove(f)
		emit("set %d %s %s", int(f), dump(a), dump(rm))
	}
}

func emitPure() {
	r := rand.New(rand.NewPCG(51, 52))
	for i := 0; i < 64; i++ {
		sig := r.Uint32()
		if i < 4 {
			sig = []uint32{0, 0xf00, 0xff00f00, 0x50654}[i]
		}
		ef, em, pt, f, m, sid := signatureSplit(sig)
		emit("signature %x %d %d %d %d %d %d %d", sig, ef, em, pt, f, m, sid, x86Family(sig))
	}
	for i := 0; i < 32; i++ {
		bx, cx, dx := r.Uint32(), r.Uint32(), r.Uint32()
		v := vendorIDFromRegs(bx, cx, dx)
		b2, c2, d2 := regsFromVendorID(v)
		emit("vendorregs %x %x %x %x %x %x %x", bx, cx, dx, v[:], b2, c2, d2)
	}
	for i := 0; i < 64; i++ {
		size, off, n := r.Uint32()&0x3fff, r.Uint32()&0x3fff, r.Uint32()&0x3fff
		switch i % 4 {
		case 0:
			size = off + n
		case 1:
			off = 0
		case 2:
			n = 0
		}
		xcr0 := []uint64{0, XCR0AmxDataMask, XCR0AmxCfgMask, r.Uint64()}[i%4]
		emit("amxsize %x %x %x %x %x %d", size, off, n, xcr0, excludeAMXTileData(size, off, n), amxExtendedStateSize(xcr0, size, off, n))
	}
	for _, b := range [][]byte{{1}, {1, 2, 3}, make([]byte, 25), append([]byte{1}, make([]byte, 48)...), {2, 0}} {
		var fs FeatureSet
		emit("loadpanic %x %q", b, catch(func() { fs.loadFunction(nil, b) }))
	}
	unsorted := Static{{Eax: 1}: {}, {Eax: 7}: {}}.marshal()
	copy(unsorted[:4], []byte{9, 0, 0, 0})
	_, err := unmarshalStatic(unsorted)
	emit("unmarshal %x %s", unsorted, errString(err))
	emit("savenil %x", (&FeatureSet{}).saveFunction())
}

func emitCPUFreq(tmp string) {
	texts := []string{
		"processor\t: 0\ncpu MHz\t\t: 2100.000\n",
		"cpu MHz\t\t: 3192.612\ncpu MHz\t\t: 1.5\n",
		"model name\t: x\n",
		"",
		"cpu MHz 2100\n",
		"cpu MHz\t: abc\n",
		"cpu MHz\t:  1_000.5 \n",
		"cpu MHz: 1e400\n",
		"cpu MHz: 0x1p4\n",
		"cpu MHz: -Inf\n",
		"xx cpu MHzz: 12:34\n",
		"cpu MHz: .5e-3\n",
	}
	p := filepath.Join(tmp, "cpuinfo")
	cpuinfoPath = p
	for _, t := range texts {
		if err := os.WriteFile(p, []byte(t), 0o644); err != nil {
			panic(err)
		}
		cpuFreqMHz = -1
		readMaxCPUFreq()
		emit("cpufreq %q %x", t, math.Float64bits(cpuFreqMHz))
		emitLogs()
	}
	cpuinfoPath = filepath.Join(tmp, "missing")
	cpuFreqMHz = -1
	readMaxCPUFreq()
	emit("cpufreq missing %x", math.Float64bits(cpuFreqMHz))
	takeLogs()
}

func emitArch(tmp string) {
	takeLogs() // Drop messages from package initialization.
	for _, h := range []hostXsave{hostAMX, hostPlain} {
		emit("host %s %d %d %d %d %d", h.name, h.size, h.maxSize, h.tileCfgSize, h.tileDataSize, h.tileDataOffset)
	}
	useHost(hostAMX)
	emitFeatures()
	emitPure()
	emitReadHWCap(tmp)
	emitCPUFreq(tmp)
	cs := cases()
	for i, c := range cs {
		reportCase(c, cs[(i+1)%len(cs)])
	}
	if _, err := os.Stat(tmp); err != nil {
		panic(err)
	}
}
