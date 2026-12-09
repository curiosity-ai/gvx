//go:build ignore

// The scenarios of the kvm golden (see oracle/golden_kvm.go and host.go).
// Part one drives the pure logic and the vCPU state machine on bare
// machines; part two boots three machines over the scripted /dev/kvm (two
// with deferred mmap handling, one that maps the whole address space) and
// drives address spaces, contexts, and teardown. Scenario lines start in
// column one; host calls follow them, indented. The C# replay is
// tests/Gvx.Tests/KvmGoldenTests.cs and must build the same scenarios.

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"sort"
	"syscall"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/ring0"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/usermem"
)

var emOut *bufio.Writer

func p(format string, a ...any) { fmt.Fprintf(emOut, format+"\n", a...) }

// emKeep holds every machine so that no finalizer runs during the output.
var emKeep []any

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	emOut = bufio.NewWriter(f)
	dieTrampolineAddr = 0xdead000
	cpuid.Initialize()
	// The scripted CPU has no LA57; keep the host from promoting tables.
	pagetables.DisableLA57()
	// machine_nocgo_xplat.go's init: the gvx build maps the whole address
	// space. Its PhysicalAddressBits preset is replaced per scenario.
	forceMappingEntireAddressSpace = true
	emPure()
	emEngines()
	if err := emOut.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

// emTry runs fn and prints a throw, an exit, or a panic.
func emTry(fn func()) {
	defer func() {
		switch r := recover().(type) {
		case nil:
		case emThrow:
			p("throw %s", string(r))
		case emExit:
			p("exit %d", int(r))
		case error:
			p("panic %s", r.Error())
		default:
			p("panic %v", r)
		}
	}()
	fn()
}

func emErr(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}

// emLayout sets the ring0 address space globals.
func emLayout(vbits, pbits uintptr) {
	ring0.VirtualAddressBits = vbits
	ring0.PhysicalAddressBits = pbits
	ring0.UserspaceSize = uintptr(1) << (vbits - 1)
	ring0.MaximumUserAddress = (ring0.UserspaceSize - 1) &^ uintptr(hostarch.PageSize-1)
	ring0.KernelStartAddress = ^uintptr(0) - (ring0.UserspaceSize - 1)
}

// emFillMaps is a typical process layout for the fill scenarios.
const emFillMaps = `8000000000-8000010000 r-xp 00000000 08:01 100                        /fake/sentry
8000010000-8000020000 rw-p 00010000 08:01 100                        /fake/sentry
7e0000000000-7e0000002000 ---s 00000000 00:01 7                      /dev/zero (deleted)
7ffff7ff9000-7ffff7ffd000 r--p 00000000 00:00 0                      [vvar]
7ffff7ffd000-7ffff7fff000 r-xp 00000000 00:00 0                      [vdso]
7ffffffde000-7ffffffff000 rw-p 00000000 00:00 0                      [stack]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0              [vsyscall]
`

// emEngineMaps is the layout of the engines. Host allocations (the Go heap
// here, the .NET heaps in the replay) may sit anywhere, so the engines use
// 48 physical address bits: nothing is filled, and every user address but
// the MMIO page is guest memory. The synthetic regions stay low, away from
// the top 8 GiB where stacks and libraries live.
const emEngineMaps = `8000000000-8000010000 r-xp 00000000 08:01 100                        /fake/sentry
8000010000-8000020000 rw-p 00010000 08:01 100                        /fake/sentry
9000000000-9000004000 r--p 00000000 00:00 0                          [vvar]
9000004000-9000006000 r-xp 00000000 00:00 0                          [vdso]
7e0000000000-7e0000002000 ---s 00000000 00:01 7                      /dev/zero (deleted)
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0              [vsyscall]
`

// ---------------------------------------------------------------- part one

func emPure() {
	emMaps()
	emFill()
	emSlots()
	emValidate()
	emSegments()
	emCPUID()
	emMaxVCPU()
	emSystemTime()
	emStates()
	emVectors()
	emBluepill()
	emVDSO()
}

func emPrintVR(vr virtualRegion) {
	p("vr %#x %#x %s shared=%t off=%#x %q", vr.virtual, vr.length, vr.accessType, vr.shared, vr.offset, vr.filename)
}

func emMaps() {
	texts := []string{
		"00400000-00452000 r-xp 00000000 08:02 173521      /usr/bin/dbus-daemon\n" +
			"00e03000-00e24000 rw-p 00000000 00:00 0           [heap]\n" +
			"7f0000000000-7f0000021000 rw-s 00001000 fd:01 99 /tmp/a file (deleted)\n" +
			"7f0000021000-7f0000022000 ---p 00000000 00:00 0 \n" +
			"7f0000022000-7f0000023000 rwxp 00000000 00:00 0\n" +
			"ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]",
		"00400000-00452000 r-xp 00000000 08:02 173521 /bin/x\nnot a maps line\n",
		"00400000-00452000 r-zp 00000000 08:02 173521 /bin/x\n",
		"",
	}
	for i, t := range texts {
		p("maps %d", i)
		emHost.maps = t
		err := applyVirtualRegions(func(vr virtualRegion) bool {
			emPrintVR(vr)
			return false
		})
		p("apply err=%s", emErr(err))
		vrs, err := parseVirtualRegions([]byte(t))
		for _, vr := range vrs {
			emPrintVR(vr)
		}
		p("parse n=%d err=%s", len(vrs), emErr(err))
	}
	// Stop early, then search.
	emHost.maps = texts[0]
	n := 0
	_ = applyVirtualRegions(func(vr virtualRegion) bool {
		n++
		return n == 2
	})
	p("stop after %d", n)
	for _, name := range []string{"[heap]", "/tmp", "[vdso]"} {
		r, err := findRegionStartingWith(name)
		p("find %q %#x %#x err=%s", name, r.virtual, r.length, emErr(err))
	}
	vrs, err := parseVirtualRegions([]byte("00500000-00400000 r-xp 00000000 08:02 1 /x\n"))
	p("inverted n=%d err=%s", len(vrs), emErr(err))
}

type emFillCase struct {
	name         string
	vbits, pbits uintptr
	maps         string
	mmaps        []uintptr
	excludeVvar  bool
	mmio         uintptr
}

func emPrintPhys(prs []physicalRegion) {
	for _, pr := range prs {
		p("phys %#x %#x -> %#x mmio=%t ro=%t", pr.virtual, pr.length, pr.physical, pr.mmio, pr.readOnly)
	}
}

func emFill() {
	const enomem = uintptr(unix.ENOMEM)
	fails := make([]uintptr, 64)
	for i := range fails {
		fails[i] = enomem
	}
	cases := []emFillCase{
		{name: "engine", vbits: 48, pbits: 48, maps: emEngineMaps, mmio: 0x7e0000000000},
		{name: "one", vbits: 48, pbits: 46, maps: emFillMaps, mmaps: []uintptr{0x10000000000}, mmio: 0x7e0000000000},
		{name: "halves", vbits: 48, pbits: 40, maps: emFillMaps, mmaps: []uintptr{enomem, 0x400000000000, 0x7f00003000, enomem, enomem, enomem, enomem, enomem, enomem, enomem, enomem, 0x7f80ffffd000}, excludeVvar: true},
		{name: "nofill", vbits: 40, pbits: 40, maps: emFillMaps, excludeVvar: true, mmio: 0x7e0000000000},
		{name: "fail", vbits: 48, pbits: 40, maps: emFillMaps, mmaps: fails},
		{name: "la57", vbits: 57, pbits: 46, maps: emFillMaps + "100000000000000-100000000001000 rw-p 00000000 00:00 0 [extended]\n", mmaps: []uintptr{0x200000000000000}},
	}
	for _, c := range cases {
		p("fill %s", c.name)
		emLayout(c.vbits, c.pbits)
		initFaultBlocks()
		emHost.maps = c.maps
		emHost.mmaps = c.mmaps
		excludeVvarRegion = c.excludeVvar
		ioeventfdMMIO.mapping = c.mmio
		regionsInExtendedSpace = nil
		emTry(func() {
			sp := fillAddressSpace()
			for _, s := range sp {
				p("special %s %#x %#x mmio=%t", s.filename, s.virtual, s.length, s.mmio)
			}
			prs := computePhysicalRegions(sp)
			emPrintPhys(prs)
			physicalRegions = prs
			for _, v := range []uintptr{0, 0x1000, 0x8000000000, 0x7e0000000000, 0x7e0000001fff, 0x10000000000, 0x7ffffffde000, 0x7ffffffff000, 0x7fffffffe000} {
				ph, l, ok := translateToPhysical(v)
				p("translate %#x -> %#x %#x %t", v, ph, l, ok)
			}
			for _, big := range []bool{false, true} {
				if big {
					archOverrideFaultBlocks()
				} else {
					initFaultBlocks()
				}
				for _, pr := range prs {
					for _, ph := range []uintptr{pr.physical, pr.physical + pr.length/2 + 0x123, pr.physical + pr.length - 1} {
						vs, ps, l, r := calculateBluepillFault(ph)
						p("fault big=%t %#x -> %#x %#x %#x %t", big, ph, vs, ps, l, r != nil)
					}
				}
				vs, ps, l, r := calculateBluepillFault(1)
				p("fault big=%t 0x1 -> %#x %#x %#x %t", big, vs, ps, l, r != nil)
			}
		})
		p("left mmaps=%d", len(emHost.mmaps))
	}
	excludeVvarRegion = false
	ioeventfdMMIO.mapping = 0
	regionsInExtendedSpace = nil
	emHost.mmaps = nil
}

// emSlotRegions is a small synthetic layout for the slot scenarios.
var emSlotRegions = []physicalRegion{
	{region: region{virtual: 0x1000, length: 0x3ffff000}, physical: 0x100001000},
	{region: region{virtual: 0x7e0000000000, length: 0x2000}, physical: 0x200000000, mmio: true},
	{region: region{virtual: 0x7f0000000000, length: 0x400000000}, physical: 0x400000000},
	{region: region{virtual: 0x7f8000000000, length: 0x1000000}, physical: 0x800000000, readOnly: true},
}

func emBareMachine(slots int) *machine {
	m := &machine{fd: 100, maxSlots: slots, usedSlots: make([]uintptr, slots)}
	m.available.L = &m.mu
	emFds[100] = "vm"
	return m
}

func emSlots() {
	emLayout(48, 40)
	initFaultBlocks()
	physicalRegions = emSlotRegions
	m := emBareMachine(4)
	k := &KVM{machine: m}
	step := func(name string, ph, l uintptr) {
		p("mapPhysical %s %#x %#x", name, ph, l)
		emTry(func() { m.mapPhysical(ph, l) })
		p("next=%d used=%#x", m.nextSlot.Load(), m.usedSlots)
	}
	step("first", 0x100001000, 0x1000)
	step("again", 0x100002000, 0x10000)
	step("mmio", 0x200000000, 0x2000)
	emHost.errs = map[string][]unix.Errno{"SET_USER_MEMORY_REGION": {unix.EEXIST}}
	step("exists", 0x400000000, 0x1000)
	step("span", 0x400000000, 0x400000000)
	step("readonly", 0x800000000, 0x1000)
	for _, v := range []uintptr{0x1000, 0x7e0000000000, 0x7f0000000000, 0x7f0200000000, 0x7f8000000000, 0x5} {
		p("hasMapped %#x %t", v, k.HasMappedVirtualAddr(v))
	}
	for _, v := range []uintptr{0, 1 << 30, 0x7f0000000000, 0x7f8000000000} {
		h, ok := k.UnmappedVirtualHint(v)
		p("hint %#x -> %#x %t", v, h, ok)
	}
	var nk *KVM
	h, ok := nk.UnmappedVirtualHint(0)
	p("nil kvm %t %#x %t", nk.HasMappedVirtualAddr(0x1000), h, ok)
	for _, e := range []unix.Errno{unix.EINVAL, unix.ENOMEM, unix.EFAULT, unix.E2BIG} {
		m2 := emBareMachine(4)
		emHost.errs = map[string][]unix.Errno{"SET_USER_MEMORY_REGION": {e}}
		p("slot errno %d", int(e))
		emTry(func() { m2.mapPhysical(0x100001000, 0x1000) })
		p("next=%d", m2.nextSlot.Load())
	}
	emHost.errs = nil
	p("unknown")
	emTry(func() { m.mapPhysical(0x1, 0x1000) })
	for _, vr := range []region{{0, 0}, {0x1000, 0x2000}, {0x3fff0000, 0x7f0000010000}, {0x7f0000001000, ^uintptr(0) - 0x7f0000000fff}} {
		for _, sp := range physicalIntersections(vr, emSlotRegions) {
			p("span %#x %#x: %#x %#x %#x", vr.virtual, vr.length, sp.virtual, sp.physical, sp.length)
		}
	}
}

func emValidate() {
	emLayout(48, 40)
	initFaultBlocks()
	physicalRegions = emSlotRegions
	m := emBareMachine(8)
	emFds[7] = "maps"
	texts := []string{
		"00001000-00003000 r-xp 00000000 08:02 1 /bin/x\n" +
			"00100000-00200000 rw-p 00000000 00:00 0 [stack]\n" +
			"7f0000000000-7f0000001000 r--p 00000000 00:00 0 [vdso]\n" +
			"7f0000001000-7f0000002000 r--p 00000000 00:00 0 [vvar]\n" +
			"7f4000000000-7f4000001000 rw-p 00000000 00:00 0 unmapped\n" +
			"ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]\n",
		"00001000-00003000 rwxp 00000000 08:02 1 /bin/x\n",
		"zz\n",
	}
	for i, t := range texts {
		emHost.fdMaps = t
		vrs, err := m.readAndValidateMappedRegions(7)
		p("validate %d n=%d err=%s", i, len(vrs), emErr(err))
		for _, vr := range vrs {
			for _, sp := range vr.spans {
				p("valid %s %#x %#x %#x", vr.accessType, sp.virtual, sp.physical, sp.length)
			}
		}
	}
	emHost.fdMaps = texts[0]
	p("sync err=%s", emErr(func() error {
		m.kernel.PageTables = pagetables.New(pagetables.NewRuntimeAllocator())
		return m.syncMappedRegionsFromFD(7)
	}()))
	emLookup("sync", m.kernel.PageTables, 0x1000)
	emLookup("sync", m.kernel.PageTables, 0x100000)
}

func emLookup(name string, pt *pagetables.PageTables, addr uint64) {
	v, phys, size, opts := pt.Lookup(hostarch.Addr(addr), false)
	if size == 0 {
		p("lookup %s %s none", name, emSym(addr))
		return
	}
	pa := uint64(phys) + (addr - uint64(v))
	p("lookup %s %s -> %s %s g=%t u=%t mt=%d", name, emSym(addr), emPhys(pa), opts.AccessType, opts.Global, opts.User, opts.MemoryType)
}

func emSegments() {
	// Raw descriptors: an available TSS at 0x12345678, and a DPL 3 data
	// segment at 0xabc000 with G, DB, and AVL set.
	var tss, g ring0.SegmentDescriptor
	*(*[2]uint32)(unsafe.Pointer(&tss)) = [2]uint32{0x56780067, 0x12008934}
	*(*[2]uint32)(unsafe.Pointer(&g)) = [2]uint32{0xc000ffff, 0xab | 0x2<<8 | 1<<12 | 3<<13 | 1<<15 | 0xf<<16 | 1<<20 | 1<<22 | 1<<23}
	descs := []struct {
		name string
		d    ring0.SegmentDescriptor
		sel  ring0.Selector
	}{
		{"kcode", ring0.KernelCodeSegment, ring0.Kcode},
		{"kdata", ring0.KernelDataSegment, ring0.Kdata},
		{"udata", ring0.UserDataSegment, ring0.Udata},
		{"ucode64", ring0.UserCodeSegment64, ring0.Ucode64},
		{"ucode32", ring0.UserCodeSegment32, ring0.Ucode32},
		{"tss", tss, ring0.Tss},
		{"g", g, 0x2b},
		{"null", ring0.SegmentDescriptor{}, 0},
	}
	for _, d := range descs {
		var s segment
		s.base, s.limit = 0x55, 0x66
		s.Load(&d.d, d.sel)
		p("segment %s %s", d.name, emSeg(&s))
	}
	var s segment
	s.Clear()
	p("segment clear %s", emSeg(&s))
}

func emCPUID() {
	var t cpuidEntries
	t.Set(cpuid.In{Eax: 1}, cpuid.Out{Eax: 1, Ebx: 2, Ecx: 3, Edx: 4})
	t.Set(cpuid.In{Eax: 7, Ecx: 1}, cpuid.Out{Eax: 5})
	t.Set(cpuid.In{Eax: 1}, cpuid.Out{Eax: 9})
	for _, in := range []cpuid.In{{Eax: 1}, {Eax: 7, Ecx: 1}, {Eax: 7}, {Eax: 2}} {
		p("cpuid %#x %#x -> %+v nr=%d", in.Eax, in.Ecx, t.Query(in), t.nr)
	}
	t.nr = _KVM_NR_CPUID_ENTRIES
	emTry(func() { t.Set(cpuid.In{Eax: 3}, cpuid.Out{}) })
}

func emMaxVCPU() {
	cases := []struct {
		ext   int64
		procs int
		cores int
	}{{-1, 4, 0}, {255, 1, 0}, {255, 2, 4}, {255, 2, 200}, {16, 8, 0}, {2, 1, 4}}
	for _, c := range cases {
		m := emBareMachine(1)
		m.applicationCores = c.cores
		emHost.procs = c.procs
		emHost.ext = map[uintptr]uintptr{}
		if c.ext >= 0 {
			emHost.ext[_KVM_CAP_MAX_VCPUS] = uintptr(c.ext)
		}
		p("maxvcpu ext=%d procs=%d cores=%d", c.ext, c.procs, c.cores)
		m.getMaxVCPU()
		p("max=%d", m.maxVCPUs)
	}
}

func emBareVCPU(m *machine, id int) *vCPU {
	c := &vCPU{id: id, fd: 200 + id, machine: m}
	emFds[c.fd] = fmt.Sprintf("vcpu%d", id)
	emReg(fmt.Sprintf("cpu%d", id), uint64(uintptr(unsafe.Pointer(c))), 1)
	emReg(fmt.Sprintf("state%d", id), uint64(uintptr(unsafe.Pointer(&c.state))), 4)
	emReg(fmt.Sprintf("sigstk%d", id), uint64(uintptr(unsafe.Pointer(&c.signalStack))), uint64(unsafe.Sizeof(c.signalStack)))
	return c
}

func emUnregVCPU(id int) {
	for _, n := range []string{"cpu", "state", "sigstk", "fp", "run"} {
		emUnreg(fmt.Sprintf("%s%d", n, id))
	}
}

func emSystemTime() {
	bitsForScaling = 48
	type stCase struct {
		name    string
		control bool
		errs    map[string][]unix.Errno
		tscs    []uint64
	}
	legacy := []uint64{1000, 1100, 2000, 1900, 3000, 3090, 4000, 4120, 5000, 5100, 6000, 6100, 7000, 7100, 8000, 8100, 9000, 9100, 10000, 10100, 11000, 11100, 12000, 12100, 13000, 13105}
	cases := []stCase{
		{name: "offset", errs: nil},
		{name: "legacy", errs: map[string][]unix.Errno{"SET_DEVICE_ATTR": {unix.ENXIO}}, tscs: legacy},
		{name: "legacy-fail", errs: map[string][]unix.Errno{"SET_DEVICE_ATTR": {unix.ENXIO}, "SET_MSRS": {0, 0, unix.EPERM}}, tscs: legacy},
		{name: "scaled", control: true, errs: map[string][]unix.Errno{"SET_DEVICE_ATTR": {unix.ENXIO}}, tscs: []uint64{0x100000000000, 0x100000400000, 0x100000400000}},
		{name: "nofreq", control: true, errs: map[string][]unix.Errno{"SET_DEVICE_ATTR": {unix.ENXIO}, "GET_TSC_KHZ": {unix.EIO}}, tscs: legacy},
		{name: "noscale", control: true, errs: map[string][]unix.Errno{"SET_DEVICE_ATTR": {unix.ENXIO}, "SET_TSC_KHZ": {unix.EINVAL}}, tscs: legacy},
		{name: "scaled-fail", control: true, errs: map[string][]unix.Errno{"SET_DEVICE_ATTR": {unix.ENXIO}, "SET_MSRS": {unix.EPERM}}, tscs: []uint64{0x100000000000, 0x100000400000}},
	}
	for _, sc := range cases {
		m := emBareMachine(1)
		m.tscControl = sc.control
		m.tscOffset = 0x1000
		c := emBareVCPU(m, 0)
		emHost.errs = sc.errs
		emHost.tscs = sc.tscs
		emHost.tscKhz = 2000000
		p("systime %s", sc.name)
		var err error
		emTry(func() { err = c.setSystemTime() })
		p("systime err=%s left=%d", emErr(err), len(emHost.tscs))
		emUnregVCPU(0)
	}
	emHost.errs = nil
	emHost.tscs = nil
}

func emStateMachine() (*machine, []*vCPU) {
	m := emBareMachine(1)
	m.maxVCPUs = 3
	m.vCPUsByTID = map[uint64]*vCPU{}
	m.vCPUsByID = make([]*vCPU, 3)
	var cs []*vCPU
	for i := 0; i < 3; i++ {
		c := emBareVCPU(m, i)
		m.vCPUsByID[i] = c
		cs = append(cs, c)
	}
	return m, cs
}

func emStates() {
	m, cs := emStateMachine()
	get := func(tid uint64) *vCPU {
		emHost.tid = tid
		c := m.Get()
		p("get tid=%d -> c%d state=%d fs=%#x gs=%#x tid=%d", tid, c.id, c.state.Load(), c.CPU.Registers().Fs_base, c.CPU.Registers().Gs_base, c.tid.Load())
		return c
	}
	put := func(c *vCPU) {
		m.Put(c)
		p("put c%d state=%d", c.id, c.state.Load())
	}
	hasFSGSBASE = false
	c := get(11)
	put(c)
	put(get(11))
	hasFSGSBASE = true
	c1 := get(12)
	c2 := get(13)
	hasFSGSBASE = false
	put(get(14))
	cs[0].state.Store(vCPUGuest)
	emHost.waitHook = func() { cs[0].state.Store(vCPUReady) }
	put(get(15))
	emHost.waitHook = nil
	put(c1)
	put(c2)
	tids := make([]uint64, 0, len(m.vCPUsByTID))
	for t := range m.vCPUsByTID {
		tids = append(tids, t)
	}
	sort.Slice(tids, func(i, j int) bool { return tids[i] < tids[j] })
	for _, t := range tids {
		p("bytid %d -> c%d", t, m.vCPUsByTID[t].id)
	}
	p("used=%d", m.usedVCPUs)

	// unlock from every state it accepts.
	for _, st := range []uint32{vCPUUser, vCPUUser | vCPUGuest, vCPUUser | vCPUWaiter, vCPUUser | vCPUGuest | vCPUWaiter, vCPUReady} {
		c := cs[1]
		c.state.Store(st)
		p("unlock from %d", st)
		emTry(c.unlock)
		p("state=%d", c.state.Load())
	}
	c = cs[2]
	c.state.Store(vCPUReady)
	c.lock()
	p("lock state=%d", c.state.Load())

	// bounce from each state.
	type bc struct {
		st    uint32
		force bool
		tg    []unix.Errno
		hook  func(c *vCPU)
	}
	exit := func(user, guest bool) func(c *vCPU) {
		return func(c *vCPU) {
			c.state.Store(vCPUReady)
			if user {
				c.userExits.Add(1)
			}
			if guest {
				c.guestExits.Add(1)
			}
		}
	}
	for _, b := range []bc{
		{st: vCPUReady},
		{st: vCPUWaiter, force: true},
		{st: vCPUUser, hook: exit(true, false)},
		{st: vCPUUser | vCPUWaiter, hook: exit(true, false)},
		{st: vCPUGuest},
		{st: vCPUGuest, force: true, tg: []unix.Errno{unix.EAGAIN}, hook: exit(true, true)},
		{st: vCPUUser | vCPUGuest, hook: exit(true, false)},
		{st: vCPUGuest | vCPUWaiter},
		{st: vCPUGuest | vCPUWaiter, force: true, hook: exit(true, true)},
		{st: vCPUUser | vCPUGuest | vCPUWaiter, force: true, hook: exit(true, true)},
		{st: 9},
	} {
		c := cs[0]
		c.tid.Store(77)
		c.state.Store(b.st)
		emHost.tgkill = b.tg
		if b.hook != nil {
			hook := b.hook
			emHost.waitHook = func() { hook(c) }
		} else {
			emHost.waitHook = nil
		}
		p("bounce %d force=%t", b.st, b.force)
		emTry(func() {
			if b.force {
				c.BounceToHost()
			} else {
				c.BounceToKernel()
			}
		})
		p("state=%d exits=%d/%d", c.state.Load(), c.userExits.Load(), c.guestExits.Load())
	}
	emHost.waitHook = nil
	emHost.tgkill = nil

	// dirty sets.
	m.maxVCPUs = 70
	ds := m.newDirtySet()
	big := &vCPU{id: 66}
	p("dirty len=%d", len(ds.vCPUMasks))
	m.vCPUsByID = append(m.vCPUsByID, make([]*vCPU, 67)...)
	m.vCPUsByID[66] = big
	p("mark %t %t %t %t", ds.mark(cs[0]), ds.mark(cs[2]), ds.mark(cs[0]), ds.mark(big))
	ds.forEach(m, func(c *vCPU) { p("dirty c%d", c.id) })
	ds.forEach(m, func(c *vCPU) { p("dirty again c%d", c.id) })
	for i := 0; i < 3; i++ {
		emUnregVCPU(i)
	}
}

type emMM struct {
	platform.MemoryManager
	as  platform.AddressSpace
	ins []byte
}

func (m *emMM) AddressSpace() platform.AddressSpace { return m.as }

func (m *emMM) CopyIn(ctx context.Context, addr hostarch.Addr, dst []byte, opts usermem.IOOpts) (int, error) {
	if m.ins == nil {
		return 0, errors.New("bad address")
	}
	return copy(dst, m.ins), nil
}

func emInfo(info *linux.SignalInfo) string {
	return fmt.Sprintf("signo=%d code=%d addr=%#x", info.Signo, info.Code, info.Addr())
}

func emVectors() {
	emLayout(48, 40)
	m := emBareMachine(1)
	c := emBareVCPU(m, 0)
	c.PCIDs = pagetables.NewPCIDs(fixedKernelPCID+1, poolPCIDs)
	pt := pagetables.New(pagetables.NewRuntimeAllocator())
	pt2 := pagetables.New(pagetables.NewRuntimeAllocator())
	vecs := []emVec{
		{vector: ring0.Syscall}, {vector: ring0.SyscallInt80},
		{vector: ring0.PageFault, cr2: 0x1234, code: 0, user: true},
		{vector: ring0.PageFault, cr2: 0x2345, code: 2, user: true},
		{vector: ring0.PageFault, cr2: 0x3456, code: 0x10, user: true},
		{vector: ring0.PageFault, cr2: 0x4567, code: 2, user: false},
		{vector: ring0.Debug, dr6: 0x4000}, {vector: ring0.Debug, dr6: 0x2}, {vector: ring0.Debug, dr6: 0},
		{vector: ring0.Breakpoint}, {vector: ring0.GeneralProtectionFault}, {vector: ring0.SegmentNotPresent},
		{vector: ring0.BoundRangeExceeded}, {vector: ring0.InvalidTSS}, {vector: ring0.StackSegmentFault},
		{vector: ring0.InvalidOpcode}, {vector: ring0.DivideByZero}, {vector: ring0.Overflow},
		{vector: ring0.X87FloatingPointException}, {vector: ring0.SIMDFloatingPointException},
		{vector: ring0.VirtualizationException}, {vector: ring0.AlignmentCheck},
		{vector: ring0.NMI, cr2: 0x5678, code: 2, user: true},
		{vector: ring0.DoubleFault}, {vector: ring0.MachineCheck}, {vector: 0x77},
	}
	regs := &arch.Registers{}
	regs.Rip, regs.Rsp = 0x401000, 0x7fff0000
	for i, v := range vecs {
		emHost.vecs = []emVec{v}
		r := *regs
		opts := ring0.SwitchOpts{Registers: &r, PageTables: pt, FullRestore: i%2 == 1}
		if i == 3 {
			opts.PageTables = pt2
		}
		var info linux.SignalInfo
		p("vector %#x", uint32(v.vector))
		emTry(func() {
			at, err := c.SwitchToUser(opts, &info)
			p("-> %s err=%s %s", at, emErr(err), emInfo(&info))
		})
	}
	for i, bad := range []uint64{1 << 47, 0xffff800000000000 - 1} {
		for f := 0; f < 4; f++ {
			r := *regs
			switch f {
			case 0:
				r.Rip = bad
			case 1:
				r.Rsp = bad
			case 2:
				r.Fs_base = bad
			case 3:
				r.Gs_base = bad
			}
			var info linux.SignalInfo
			at, err := c.SwitchToUser(ring0.SwitchOpts{Registers: &r, PageTables: pt}, &info)
			p("noncanonical %d %d -> %s err=%s %s", i, f, at, emErr(err), emInfo(&info))
		}
	}
	emUnregVCPU(0)
}

func emBluepill() {
	emLayout(48, 40)
	var k ring0.Kernel
	k.Init(1)
	emKernelRanges(&k)
	m := emBareMachine(1)
	m.vCPUsByID = make([]*vCPU, 1)
	c := emBareVCPU(m, 0)
	c.CPU.Init(&k, 0, c)
	m.vCPUsByID[0] = c
	fp := c.FloatingPointState()
	emReg("fp0", uint64(uintptr(unsafe.Pointer(fp.BytePointer()))), uint64(len(*fp)))
	runDataSize = 0x3000
	r, err := mapRunData(c.fd)
	if err != nil {
		panic(err)
	}
	c.runData = r
	kflags := uint64(ring0.KernelFlagsSet)
	uflags := uint64(ring0.UserFlagsSet) | 0x200
	type bpCase struct {
		name  string
		state uint32
		runs  []emRun
		regs  userRegs
		rsp   uint64
		errs  map[string][]unix.Errno
	}
	hlt := emRun{exit: _KVM_EXIT_HLT}
	cases := []bpCase{
		{name: "hlt", state: vCPUUser, runs: []emRun{hlt}},
		{name: "waiter", state: vCPUUser | vCPUWaiter, runs: []emRun{
			{errno: unix.EINTR, sigErr: unix.EAGAIN},
			{errno: unix.EINTR, sig: uintptr(unix.SIGCHLD)},
			{exit: _KVM_EXIT_IRQ_WINDOW_OPEN}, hlt}},
		{name: "stop", state: vCPUUser, regs: userRegs{RFLAGS: uflags}, runs: []emRun{
			{errno: unix.EINTR, ready: 1, ifFlag: 1, sig: uintptr(unix.SIGCHLD)}, hlt}},
		{name: "kernel-flags", state: vCPUUser, regs: userRegs{RFLAGS: kflags | 0x200}, runs: []emRun{
			{errno: unix.EINTR, ready: 1, ifFlag: 1, sig: uintptr(unix.SIGCHLD)}, hlt}},
		{name: "if-off", state: vCPUUser, runs: []emRun{{errno: unix.EINTR, ready: 1, sig: uintptr(unix.SIGCHLD)}}},
		{name: "bad-signal", state: vCPUUser, runs: []emRun{{errno: unix.EINTR, sig: 5}}},
		{name: "wait-error", state: vCPUUser, runs: []emRun{{errno: unix.EINTR, sigErr: unix.EINVAL}}},
		{name: "sigbus", state: vCPUUser, runs: []emRun{{errno: unix.EFAULT}, hlt}},
		{name: "enosys", state: vCPUUser, runs: []emRun{{errno: unix.ENOSYS}}},
		{name: "enomem", state: vCPUUser, runs: []emRun{{errno: unix.ENOMEM}}},
		{name: "enospc", state: vCPUUser, runs: []emRun{{errno: unix.ENOSPC}}},
		{name: "e2big", state: vCPUUser, runs: []emRun{{errno: unix.E2BIG}}},
		{name: "io", state: vCPUUser, regs: userRegs{RIP: 0x401000, RSP: 0x7fff0000, RBP: 0x7fff0100, RFLAGS: uflags}, runs: []emRun{{exit: _KVM_EXIT_IO, data: [4]uint64{0x10001, 2, 3, 4}}}},
		{name: "exception", state: vCPUUser, regs: userRegs{RIP: 0x501000, RSP: 0x6fff0000, RBP: 0x6fff0100, RFLAGS: kflags}, runs: []emRun{{exit: _KVM_EXIT_EXCEPTION, data: [4]uint64{0xd}}}},
		{name: "internal", state: vCPUUser, runs: []emRun{{exit: _KVM_EXIT_INTERNAL_ERROR, data: [4]uint64{1}}, hlt}},
		{name: "hypercall", state: vCPUUser, runs: []emRun{{exit: _KVM_EXIT_HYPERCALL}}},
		{name: "debug", state: vCPUUser, runs: []emRun{{exit: _KVM_EXIT_DEBUG}}},
		{name: "mmio", state: vCPUUser, runs: []emRun{{exit: _KVM_EXIT_MMIO, data: [4]uint64{0xfee00000}}}},
		{name: "shutdown", state: vCPUUser, runs: []emRun{{exit: _KVM_EXIT_SHUTDOWN}}},
		{name: "fail-entry", state: vCPUUser, runs: []emRun{{exit: _KVM_EXIT_FAIL_ENTRY, data: [4]uint64{0x80000021, 7, 8, 9}}}},
		{name: "unknown", state: vCPUUser, runs: []emRun{{exit: _KVM_EXIT_ARM_NISV, data: [4]uint64{5, 6, 7, 8}}}},
		{name: "bad-state", state: vCPUReady, runs: []emRun{hlt}},
		{name: "sanity", state: vCPUUser, rsp: 0xffff800000001000, runs: []emRun{hlt}},
		{name: "die-regs", state: vCPUUser, errs: map[string][]unix.Errno{"GET_REGS": {unix.EIO}}, runs: []emRun{{exit: _KVM_EXIT_IO}}},
		{name: "sigbus-noshadow", state: vCPUUser, runs: []emRun{{errno: unix.EFAULT}, hlt}},
	}
	for i, bc := range cases {
		emHost.runs = bc.runs
		emHost.regs = bc.regs
		emHost.errs = bc.errs
		emHost.shadow = 1
		if bc.name == "sigbus-noshadow" {
			emHost.shadow = 0
		}
		c.state.Store(bc.state)
		run := c.runData
		run.requestInterruptWindow = 0
		ctx := &arch.UContext64{}
		mc := &ctx.MContext
		mc.Rax = uint64(uintptr(unsafe.Pointer(c)))
		mc.Rbx, mc.Rcx, mc.Rdx, mc.Rsi, mc.Rdi = 0x11, 0x12, 0x13, 0x14, 0x15
		mc.R8, mc.R9, mc.R10, mc.R11, mc.R12, mc.R13, mc.R14, mc.R15 = 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
		mc.Rbp, mc.Rsp, mc.Rip, mc.Eflags = 0x7ffe0100, 0x7ffe0000, 0x400100+uint64(i), 0x246
		if bc.rsp != 0 {
			mc.Rsp = bc.rsp
		}
		p("bluepill %s", bc.name)
		emTry(func() { bluepillHandler(unsafe.Pointer(ctx)) })
		regs := c.CPU.Registers()
		p("state=%d exits=%d req=%d msg=%q", c.state.Load(), c.guestExits.Load(), run.requestInterruptWindow, c.dieState.message)
		p("ctx rax=%s rbx=%s rcx=%#x rsp=%#x rbp=%#x rip=%#x r9=%#x r10=%#x r11=%#x r12=%#x r13=%#x r14=%#x eflags=%#x fp=%s",
			emSym(mc.Rax), emSym(mc.Rbx), mc.Rcx, mc.Rsp, mc.Rbp, mc.Rip, mc.R9, mc.R10, mc.R11, mc.R12, mc.R13, mc.R14, mc.Eflags, emSym(mc.Fpstate))
		p("cpu rip=%#x rsp=%#x eflags=%#x cs=%#x ds=%#x ss=%#x", regs.Rip, regs.Rsp, regs.Eflags, regs.Cs, regs.Ds, regs.Ss)
		c.dieState.message = ""
	}
	emHost.runs, emHost.errs = nil, nil
	p("kernel-syscall")
	c.CPU.Registers().Rax = 3
	c.KernelException(ring0.Vector(bounce))
	p("eflags=%#x", c.CPU.Registers().Eflags)
	emUnregVCPU(0)
	emUnreg("entries")
	emUnreg("idt")
}

// emVDSO is a stub: shadow vDSO patching runs only with a TSC offset, which
// the engines do not set.
func emVDSO() {}

// ---------------------------------------------------------------- part two

type emFile struct {
	memmap.File
	mem []byte
}

func (f *emFile) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeqOf(safemem.BlockFromSafeSlice(f.mem[fr.Start:fr.End])), nil
}

func (f *emFile) MemoryType() hostarch.MemoryType { return hostarch.MemoryTypeWriteBack }

func emAligned(name string, n int) []byte {
	buf := make([]byte, n+0x1000)
	off := int((0x1000 - uintptr(unsafe.Pointer(&buf[0]))&0xfff) & 0xfff)
	mem := buf[off : off+n : off+n]
	emReg(name, uint64(uintptr(unsafe.Pointer(&mem[0]))), uint64(n))
	emKeep = append(emKeep, buf)
	return mem
}

// emCPUIDTable is the KVM_GET_SUPPORTED_CPUID answer: an Intel CPU with
// XSAVE, PCID, FSGSBASE, SMEP, SMAP, UMIP, 48 virtual and 48 physical
// address bits.
func emCPUIDTable() []cpuidEntry {
	e := func(fn, idx, eax, ebx, ecx, edx uint32) cpuidEntry {
		return cpuidEntry{function: fn, index: idx, eax: eax, ebx: ebx, ecx: ecx, edx: edx}
	}
	return []cpuidEntry{
		e(0, 0, 0xd, 0x756e6547, 0x6c65746e, 0x49656e69),
		e(1, 0, 0x906ea, 0x800, 1<<0|1<<1|1<<9|1<<12|1<<13|1<<17|1<<19|1<<20|1<<23|1<<25|1<<26|1<<28, 0x178bfbff),
		e(7, 0, 0, 1<<0|1<<7|1<<20, 1<<2, 0),
		e(0xd, 0, 0x7, 0x340, 0x340, 0),
		e(0xd, 1, 0x1, 0, 0, 0),
		e(0x80000000, 0, 0x80000008, 0, 0, 0),
		e(0x80000001, 0, 0, 0, 1, 1<<11|1<<20|1<<27|1<<29),
		e(0x80000008, 0, 0x3030, 0, 0, 0),
	}
}

func emEngineHost() {
	emLayout(48, 48)
	ring0.PhysicalAddressBits = 0
	initFaultBlocks()
	t := emCPUIDTable()
	var hostTable cpuidEntries
	for _, en := range t {
		hostTable.Set(cpuid.In{Eax: en.function, Ecx: en.index}, cpuid.Out{Eax: en.eax, Ebx: en.ebx, Ecx: en.ecx, Edx: en.edx})
	}
	emHost.feats = cpuid.FeatureSet{Function: &hostTable}
	emHost.cpuid = t
	emHost.maps = emEngineMaps
	emHost.mmaps = []uintptr{0x7e0000000000}
	emHost.procs = 1
	emHost.tscKhz = 2000000
	emHost.ext = map[uintptr]uintptr{_KVM_CAP_MAX_VCPUS: 255, _KVM_CAP_MAX_MEMSLOTS: 32764, _KVM_CAP_TSC_CONTROL: 1}
	emHost.errs = map[string][]unix.Errno{"GET_SUPPORTED_CPUID": {unix.ENOMEM}}
}

func emDevice() *fd.FD {
	n, err := syscall.Open("/dev/null", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	emFds[n] = "dev"
	return fd.New(n)
}

func emNewKVM(deferred bool) *KVM {
	emTables = nil
	var k *KVM
	var err error
	if deferred {
		k, err = NewDeferredMmap(emDevice(), Config{ApplicationCores: 1})
	} else {
		k, err = New(emDevice(), Config{ApplicationCores: 1})
	}
	if err != nil {
		panic(err)
	}
	emKeep = append(emKeep, k)
	for _, c := range k.machine.vCPUsByID {
		emReg(fmt.Sprintf("cpu%d", c.id), uint64(uintptr(unsafe.Pointer(c))), 1)
		emReg(fmt.Sprintf("state%d", c.id), uint64(uintptr(unsafe.Pointer(&c.state))), 4)
		emReg(fmt.Sprintf("sigstk%d", c.id), uint64(uintptr(unsafe.Pointer(&c.signalStack))), uint64(unsafe.Sizeof(c.signalStack)))
	}
	p("machine vcpus=%d slots=%d tsc=%t freq=%d used=%d next=%d", k.machine.maxVCPUs, k.machine.maxSlots, k.machine.tscControl, k.machine.tscFrequency, k.machine.usedVCPUs, k.machine.nextSlot.Load())
	return k
}

func emDestroy(k *KVM) {
	p("destroy")
	k.machine.Destroy()
	for _, c := range k.machine.vCPUsByID {
		emUnregVCPU(c.id)
	}
	p("pool len=%d", machinePoolLen.Load())
}

func emEngines() {
	emEngineHost()
	emSlotDefer = true

	// A deferred machine that maps the whole address space later.
	p("engine deferred-ensure")
	k := emNewKVM(true)
	p("needs trap=%t seal=%s", k.NeedsDeferredMmapTrap(), emErr(k.SealError()))
	emPhysProbe(k)
	file := emAligned("file", 0x10000)
	as, err := k.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		panic(err)
	}
	emHost.tid = 21
	p("mapfile err=%s", emErr(as.MapFile(0x400000, &emFile{mem: file}, memmap.FileRange{Start: 0, End: 0x4000}, hostarch.ReadWrite, false)))
	emLookup("as", as.(*addressSpace).pageTables, 0x400000)
	emLookup("as", as.(*addressSpace).pageTables, 0x403000)
	emLookup("as", as.(*addressSpace).pageTables, 0x404000)
	emHost.quiet = true
	emHost.calls = map[string]int{}
	err = k.EnsureFullAddressSpaceMapped()
	emHost.quiet = false
	emCalls()
	p("ensure err=%s needs trap=%t next=%d", emErr(err), k.NeedsDeferredMmapTrap(), k.machine.nextSlot.Load())
	p("ensure again err=%s", emErr(k.EnsureFullAddressSpaceMapped()))
	p("seal err=%s", emErr(k.SealWithMmapTrap(7, emFilter)))
	as.Release()
	emDestroy(k)

	// A deferred machine sealed with the mmap trap.
	p("engine deferred-seal")
	k = emNewKVM(true)
	p("seal missing fd err=%s", emErr(k.SealWithMmapTrap(-1, emFilter)))
	emHost.fdMaps = "8000000000-8000010000 r-xp 00000000 08:01 100 /fake/sentry\n" +
		"8000010000-8000020000 rw-p 00010000 08:01 100 /fake/sentry\n" +
		"a000100000-a000200000 rw-p 00000000 00:00 0 [stack]\n"
	p("seal err=%s", emErr(k.SealWithMmapTrap(7, emFilter)))
	p("needs trap=%t seal=%s", k.NeedsDeferredMmapTrap(), emErr(k.SealError()))
	p("seal again err=%s", emErr(k.SealWithMmapTrap(7, emFilter)))
	p("ensure err=%s", emErr(k.EnsureFullAddressSpaceMapped()))
	emLookup("kernel", k.machine.kernel.PageTables, 0x8000000000)
	emDestroy(k)

	// A machine that maps the whole address space up front.
	emSlotDefer = false
	p("engine full")
	k = emNewKVM(false)
	p("needs trap=%t unit=%#x min=%#x max=%#x conc=%d cpunums=%t preempt=%t tsc=%#x",
		k.NeedsDeferredMmapTrap(), k.MapUnit(), k.MinUserAddress(), k.MaxUserAddress(), k.ConcurrencyCount(), k.HasCPUNumbers(), k.DetectsCPUPreemption(), k.TSCOffset())
	freq, ok := k.TSCFrequency()
	p("freq=%d %t", freq, ok)
	emPhysProbe(k)
	as, err = k.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		panic(err)
	}
	kas := as.(*addressSpace)
	emHost.tid = 41
	p("mapfile err=%s", emErr(as.MapFile(0x400000, &emFile{mem: file}, memmap.FileRange{Start: 0, End: 0x4000}, hostarch.ReadWrite, false)))
	emLookup("as", kas.pageTables, 0x401000)
	p("mapfile again err=%s", emErr(as.MapFile(0x401000, &emFile{mem: file}, memmap.FileRange{Start: 0x8000, End: 0xa000}, hostarch.Read, true)))
	emLookup("as", kas.pageTables, 0x401000)
	emLookup("as", kas.pageTables, 0x402000)
	p("unmap")
	as.Unmap(0x402000, 0x1000)
	emLookup("as", kas.pageTables, 0x402000)
	emLookup("as", kas.pageTables, 0x403000)
	emSwitches(k, as)
	emHost.tid = 51
	c51 := k.machine.Get()
	// Only c0 is free: Get steals it whatever the map order.
	k.machine.vCPUsByID[1].state.Store(vCPUUser)
	emHost.tid = 52
	c52 := k.machine.Get()
	p("get c%d c%d", c51.id, c52.id)
	k.machine.Put(c51)
	k.machine.Put(c52)
	k.machine.vCPUsByID[1].state.Store(vCPUReady)
	p("preempt %s", emErr(k.PreemptCPU(1)))
	p("preempt all %s", emErr(k.PreemptAllCPUs()))
	p("cpunums")
	emTry(func() { k.NumCPUs() })
	as.Release()
	emLookup("as", kas.pageTables, 0x400000)
	emDestroy(k)
}

func emFilter(rs seccomp.RuleSet) error {
	p("filter rules=%d action=%s", rs.Rules.Size(), rs.Action)
	return nil
}

func emCalls() {
	keys := make([]string, 0, len(emHost.calls))
	for k := range emHost.calls {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p("calls %s %d", k, emHost.calls[k])
	}
}

// emPhysProbe prints the kernel and upper page table views of the
// registered allocations and the synthetic layout.
func emPhysProbe(k *KVM) {
	m := k.machine
	kpt, upt := m.kernel.PageTables, m.upperSharedPageTables
	for _, name := range []string{"entries", "idt", "run0", "run2"} {
		for _, r := range emRanges {
			if r.name == name {
				emLookup("kernel", kpt, r.base)
				emLookup("kernel", kpt, uint64(ring0.KernelStartAddress)+r.base)
				emLookup("upper", upt, uint64(ring0.KernelStartAddress)+r.base)
			}
		}
	}
	for _, a := range []uint64{0x8000000000, 0x8000010000, 0x9000004000, 0x9000000000, 0x7e0000000000, 0x10000000000, 0x1000} {
		emLookup("kernel", kpt, a)
		emLookup("upper", upt, uint64(ring0.KernelStartAddress)+a)
	}
	p("ready only=%t", upt.Allocator.(*allocator).cpu == nil)
}

func emSwitches(k *KVM, as platform.AddressSpace) {
	pc := k.NewContext(nil)
	mm := &emMM{as: as}
	ac := arch.New(arch.AMD64)
	r := &ac.StateData().Regs
	r.Rip, r.Rsp, r.Rax = 0x401000, 0x7fff0000, 39
	sw := func(name string, rseq int32, vecs ...emVec) {
		emHost.vecs = vecs
		p("switch %s", name)
		emTry(func() {
			info, at, err := pc.Switch(nil, mm, ac, rseq)
			s := "nil"
			if info != nil {
				s = emInfo(info)
			}
			p("-> %s err=%s %s last=%d left=%d", at, emErr(err), s, pc.LastCPUNumber(), len(emHost.vecs))
		})
	}
	sw("syscall", -1, emVec{vector: ring0.Syscall})
	sw("fault", -1, emVec{vector: ring0.PageFault, cr2: 0x404000, code: 2, user: true})
	sw("rseq-ok", 0, emVec{vector: ring0.Syscall})
	sw("rseq-moved", 2, emVec{vector: ring0.Syscall})
	sw("gpf", -1, emVec{vector: ring0.GeneralProtectionFault})
	mm.ins = []byte{0x0f, 0x0b}
	sw("gpf-ud", -1, emVec{vector: ring0.GeneralProtectionFault})
	pc.Interrupt()
	sw("interrupted", -1, emVec{vector: ring0.Syscall})
	emHost.tid = 42
	sw("other-thread", -1, emVec{vector: ring0.Syscall})
	pc.(*platformContext).NotifyInterrupt()
	pc.Preempt()
	sw("preempted", -1, emVec{vector: ring0.Syscall})
	kas := as.(*addressSpace)
	c1 := k.machine.vCPUsByID[1]
	p("touch %t %t", kas.Touch(c1), kas.Touch(c1))
	c1.active.set(kas)
	c1.state.Store(vCPUGuest)
	p("invalidate")
	kas.Invalidate()
	c1.state.Store(vCPUReady)
	c1.active.set(nil)
}
