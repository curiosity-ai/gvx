//go:build ignore

// The scenarios of the slimvm golden (see oracle/golden_slimvm.go and
// host.go). Part one drives the pure logic, the vCPU state machine, the
// exits, and the bluepill handler on bare machines; part two boots machines
// over the scripted /dev/slimvm and drives vCPU acquisition, address
// spaces, contexts, and teardown. Scenario lines start in column one; host
// calls follow them, indented. The C# replay is
// tests/Gvx.Tests/SlimvmGoldenTests.cs and must build the same scenarios.

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"syscall"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bitmap"
	pkgcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/ring0"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
	"z.gfire.dev/gvx/pkg/safemem"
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
	cpuid.Initialize()
	// The scripted CPU has no LA57; keep the host from promoting tables.
	pagetables.DisableLA57()
	nrDummyBytes = 0x2000
	dummyBytes = emAligned("dummy", 0x2000)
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

func emAligned(name string, n int) []byte {
	buf := make([]byte, n+0x1000)
	off := int((0x1000 - uintptr(unsafe.Pointer(&buf[0]))&0xfff) & 0xfff)
	mem := buf[off : off+n : off+n]
	emReg(name, uint64(uintptr(unsafe.Pointer(&mem[0]))), uint64(n))
	emKeep = append(emKeep, buf)
	return mem
}

func emLookup(name string, pt *pagetables.PageTables, addr uint64) {
	v, phys, size, opts := pt.Lookup(hostarch.Addr(addr), false)
	if size == 0 {
		p("lookup %s %s none", name, emSym(addr))
		return
	}
	pa := uint64(phys) + (addr - uint64(v))
	p("lookup %s %s -> %s %s g=%t u=%t", name, emSym(addr), emPhys(pa), opts.AccessType, opts.Global, opts.User)
}

func emInfo(info *linux.SignalInfo) string {
	return fmt.Sprintf("signo=%d code=%d addr=%#x", info.Signo, info.Code, info.Addr())
}

// emFeatures is an Intel CPU with XSAVE, PCID, FSGSBASE, SMEP, SMAP, UMIP,
// 48 virtual and 48 physical address bits.
func emFeatures() cpuid.FeatureSet {
	s := cpuid.Static{
		{Eax: 0}:          {Eax: 0xd, Ebx: 0x756e6547, Ecx: 0x6c65746e, Edx: 0x49656e69},
		{Eax: 1}:          {Eax: 0x906ea, Ebx: 0x800, Ecx: 1<<0 | 1<<1 | 1<<9 | 1<<12 | 1<<13 | 1<<17 | 1<<19 | 1<<20 | 1<<23 | 1<<25 | 1<<26 | 1<<28, Edx: 0x178bfbff},
		{Eax: 7}:          {Ebx: 1<<0 | 1<<7 | 1<<20, Ecx: 1 << 2},
		{Eax: 0xd}:        {Eax: 0x7, Ebx: 0x340, Ecx: 0x340},
		{Eax: 0xd, Ecx: 1}: {Eax: 0x1},
		{Eax: 0x80000000}: {Eax: 0x80000008},
		{Eax: 0x80000001}: {Ecx: 1, Edx: 1<<11 | 1<<20 | 1<<27 | 1<<29},
		{Eax: 0x80000008}: {Eax: 0x3030},
	}
	return cpuid.FeatureSet{Function: s}
}

// ---------------------------------------------------------------- part one

func emPure() {
	emPhysMap()
	emMaxVCPU()
	emIDs()
	emPCIDs()
	emStates()
	emVectors()
	emBluepill()
}

func emPrintPhys() {
	for _, pr := range physicalRegions {
		p("phys %#x %#x -> %#x", pr.virtual, pr.length, pr.physical)
	}
}

func emPhysMap() {
	type fillCase struct {
		name         string
		vbits, pbits uintptr
		mmaps        []uintptr
	}
	enomem := uintptr(unix.ENOMEM)
	exhaust := make([]uintptr, 40)
	for i := range exhaust {
		exhaust[i] = enomem
	}
	cases := []fillCase{
		{"none", 48, 48, nil},
		{"fill", 40, 38, []uintptr{enomem, enomem, 0x4600000000, 0x1000000000, 0x5800000000, 0x2200000000, 0x6a00000000, 0x3400000000}},
		{"exhaust", 40, 38, exhaust},
	}
	for _, c := range cases {
		p("fill %s", c.name)
		emLayout(c.vbits, c.pbits)
		emHost.mmaps = c.mmaps
		physicalRegions = nil
		emTry(func() {
			ex := fillAddressSpace()
			for _, r := range ex {
				p("excluded %#x %#x", r.virtual, r.length)
			}
			physicalRegions = computePhysicalRegions(ex)
		})
		p("left mmaps=%d", len(emHost.mmaps))
		emPrintPhys()
		for _, v := range []uintptr{0, 0x1000, 0x1000000000, 0x1040008000, 0x2200001234, 0x7ffffff000, 0x7fffffe000, 0x7ffffffffe000} {
			ph, l, ok := translateToPhysical(v)
			p("translate %#x -> %#x %#x %t", v, ph, l, ok)
		}
		for _, pr := range physicalRegions {
			for _, ph := range []uintptr{pr.physical, pr.physical + 0x1234, pr.physical + pr.length - 1} {
				vs, ps, l, ok := calculateBluepillFault(ph)
				p("fault %#x -> %#x %#x %#x %t", ph, vs, ps, l, ok)
			}
		}
		vs, ps, l, ok := calculateBluepillFault(1)
		p("fault 0x1 -> %#x %#x %#x %t", vs, ps, l, ok)
	}
	// A synthetic layout with a hole at virtual zero.
	emLayout(48, 48)
	physicalRegions = computePhysicalRegions([]region{{virtual: 0, length: 0x10000}, {virtual: 0x40000000, length: 0x1000}, {virtual: 0x7f0000000000, length: 0xffffff000}})
	p("synthetic")
	emPrintPhys()
	m := &machine{}
	for _, pr := range physicalRegions {
		m.mapPhysical(pr.physical, pr.length)
	}
	m.mapPhysical(physicalRegions[0].physical, 0x1000)
	for _, r := range m.memoryRegions {
		p("region gpa=%#x size=%#x uaddr=%#x", r.guestPhysAddr, r.memorySize, r.userspaceAddr)
	}
	p("unknown")
	emTry(func() { m.mapPhysical(0x1, 0x1000) })
	physicalRegions = nil
}

func emMaxVCPU() {
	for _, c := range []struct{ procs, cores int }{{1, 0}, {2, 4}, {4, 1}, {1000, 0}, {0, 0}, {100, 2000}} {
		m := &machine{applicationCores: c.cores}
		emHost.procs = c.procs
		m.getMaxVCPU()
		p("maxvcpu procs=%d cores=%d -> %d", c.procs, c.cores, m.maxVCPUs)
	}
}

func emIDs() {
	m := &machine{maxVCPUs: 3}
	m.allocatedVCPUIDs = newIDBitmap()
	for i := 0; i < 4; i++ {
		id, ok := m.allocateVCPUID()
		p("allocate %d %t", id, ok)
	}
	m.freeVCPUID(1)
	id, ok := m.allocateVCPUID()
	p("allocate after free %d %t", id, ok)
	for _, bad := range []int{-1, _SLIMVM_NR_VCPUS} {
		emTry(func() { m.freeVCPUID(bad) })
	}
}

func emPCIDs() {
	hasGuestPCID = false
	initPCIDs()
	p("pcids off len=%d", len(pcidCache))
	hasGuestPCID = true
	initPCIDs()
	p("pcids len=%d first=%d last=%d", len(pcidCache), pcidCache[0], pcidCache[len(pcidCache)-1])
	var a, b uint16
	p("assign %d %d %d", assignPCID(&a), assignPCID(&a), assignPCID(&b))
	dropPCID(0)
	dropPCID(a)
	var c uint16
	p("assign after drop %d len=%d", assignPCID(&c), len(pcidCache))
	var bm pcidBitmap
	bm.set(5)
	bm.set(4095)
	bm.set(64)
	p("bitmap %t %t %t %t", bm.test(5), bm.test(4095), bm.test(64), bm.test(6))
	bm.clear(5)
	p("bitmap cleared %t %#x %#x", bm.test(5), bm[1].Load(), bm[63].Load())
	// Restore the full cache for the engines.
	pcidCache = nil
	initPCIDs()
}

// emKernel is the ring0 kernel of the bare vCPUs.
var emKernel ring0.Kernel

func emBareVCPU(m *machine, id int) *vCPU {
	c := &vCPU{id: id, machine: m}
	c.CPU.Init(&emKernel, id, c)
	c.vmxConfig.vcpu = uint64(300 + id)
	emReg(fmt.Sprintf("cpu%d", id), uint64(uintptr(unsafe.Pointer(c))), 1)
	emReg(fmt.Sprintf("state%d", id), uint64(uintptr(unsafe.Pointer(&c.state))), 4)
	fp := c.FloatingPointState()
	emReg(fmt.Sprintf("fp%d", id), uint64(uintptr(unsafe.Pointer(fp.BytePointer()))), uint64(len(*fp)))
	return c
}

func emUnregVCPU(id int) {
	for _, n := range []string{"cpu", "state", "fp"} {
		emUnreg(fmt.Sprintf("%s%d", n, id))
	}
}

func emStates() {
	emLayout(48, 40)
	emKernel.Init(3)
	emKernelRanges(&emKernel)
	m := &machine{maxVCPUs: 3, vCPUs: map[uint64]*vCPU{}}
	m.available.L = &m.mu
	var cs []*vCPU
	for i := 0; i < 3; i++ {
		cs = append(cs, emBareVCPU(m, i))
	}
	m.vCPUs[11] = cs[0]
	m.vCPUs[12] = cs[1]
	m.vCPUs[13] = cs[2]

	// unlock from every state it accepts.
	for _, st := range []uint32{vCPUUser, vCPUUser | vCPUGuest, vCPUUser | vCPUWaiter, vCPUUser | vCPUGuest | vCPUWaiter, vCPUReady} {
		c := cs[1]
		c.state.Store(st)
		p("unlock from %d", st)
		emTry(c.unlock)
		p("state=%d", c.state.Load())
	}
	c := cs[2]
	c.state.Store(vCPUReady)
	c.lock()
	p("lock state=%d", c.state.Load())
	c.state.Store(vCPUReady)

	// bounce from each state.
	type bc struct {
		st    uint32
		force bool
		tg    []unix.Errno
		waits []unix.Errno
		hook  func(c *vCPU)
		kill  func(c *vCPU)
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
	n := 0
	twice := func(c *vCPU) {
		n++
		if n == 2 {
			exit(true, true)(c)
		}
	}
	for _, b := range []bc{
		{st: vCPUReady},
		{st: vCPUWaiter, force: true},
		{st: vCPUUser, hook: exit(true, false)},
		{st: vCPUUser | vCPUWaiter, hook: exit(true, false)},
		{st: vCPUUser | vCPUWaiter, waits: []unix.Errno{unix.ETIMEDOUT}, hook: twice},
		{st: vCPUGuest},
		{st: vCPUGuest, force: true, tg: []unix.Errno{unix.EAGAIN, 0, unix.ESRCH}, kill: twice},
		{st: vCPUUser | vCPUGuest, hook: exit(true, false)},
		{st: vCPUUser | vCPUGuest, tg: []unix.Errno{unix.ESRCH}, hook: exit(true, false)},
		{st: vCPUUser | vCPUGuest, tg: []unix.Errno{unix.EPERM}},
		{st: vCPUGuest | vCPUWaiter},
		{st: vCPUGuest | vCPUWaiter, force: true, waits: []unix.Errno{unix.EINTR}, hook: exit(true, true)},
		{st: vCPUGuest, force: true, tg: []unix.Errno{unix.EPERM}},
		{st: vCPUUser | vCPUGuest | vCPUWaiter, force: true, waits: []unix.Errno{unix.EINVAL}},
		{st: 9},
	} {
		c := cs[0]
		c.tid.Store(77)
		c.state.Store(b.st)
		emHost.tgkill = b.tg
		emHost.waitErrs = b.waits
		n = 0
		if b.hook != nil {
			hook := b.hook
			emHost.waitHook = func() { hook(c) }
		} else {
			emHost.waitHook = nil
		}
		emHost.killHook = nil
		if b.kill != nil {
			kill := b.kill
			emHost.killHook = func() { kill(c) }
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
	emHost.killHook = nil
	emHost.tgkill = nil
	emHost.waitErrs = nil
	cs[0].state.Store(vCPUReady)

	// The steal path of Get: only c2 is free.
	cs[0].state.Store(vCPUUser)
	cs[1].state.Store(vCPUUser)
	m.allocatedVCPUIDs = newIDBitmap()
	for i := 0; i < 3; i++ {
		m.allocateVCPUID()
	}
	emHost.tid = 14
	got := m.Get()
	p("steal c%d state=%d tid=%d fs=%#x gs=%#x", got.id, got.state.Load(), got.tid.Load(), got.CPU.Registers().Fs_base, got.CPU.Registers().Gs_base)
	emHost.tid = 11
	got = m.Get()
	p("exact c%d state=%d", got.id, got.state.Load())
	tids := make([]uint64, 0, len(m.vCPUs))
	for t := range m.vCPUs {
		tids = append(tids, t)
	}
	sort.Slice(tids, func(i, j int) bool { return tids[i] < tids[j] })
	for _, t := range tids {
		p("bytid %d -> c%d", t, m.vCPUs[t].id)
	}
	m.Put(got)
	p("put state=%d", got.state.Load())
	cs[1].state.Store(vCPUReady)
	cs[2].state.Store(vCPUReady)

	// Dirty sets.
	var ds dirtySet
	big := &vCPU{id: 70}
	m.vCPUs[70] = big
	p("mark %t %t %t %t", ds.mark(cs[0]), ds.mark(cs[2]), ds.mark(cs[0]), ds.mark(big))
	for round := 0; round < 2; round++ {
		var ids []int
		ds.forEach(m, func(c *vCPU) { ids = append(ids, c.id) })
		sort.Ints(ids)
		p("dirty %v", ids)
	}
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

func (m *emMM) CopyIn(ctx pkgcontext.Context, addr hostarch.Addr, dst []byte, opts usermem.IOOpts) (int, error) {
	if m.ins == nil {
		return 0, errors.New("bad address")
	}
	return copy(dst, m.ins), nil
}

func emVectors() {
	emLayout(48, 40)
	m := &machine{}
	c := emBareVCPU(m, 0)
	pt := pagetables.New(pagetables.NewRuntimeAllocator())
	vecs := []emVec{
		{vector: ring0.Syscall}, {vector: ring0.SyscallInt80},
		{vector: ring0.PageFault, cr2: 0x1234, code: 0, user: true},
		{vector: ring0.PageFault, cr2: 0x2345, code: 2, user: true},
		{vector: ring0.PageFault, cr2: 0x3456, code: 0x10, user: true},
		{vector: ring0.PageFault, cr2: 0x4567, code: 2, user: false},
		{vector: ring0.Debug}, {vector: ring0.Breakpoint}, {vector: ring0.GeneralProtectionFault},
		{vector: ring0.SegmentNotPresent}, {vector: ring0.BoundRangeExceeded}, {vector: ring0.InvalidTSS},
		{vector: ring0.StackSegmentFault}, {vector: ring0.InvalidOpcode}, {vector: ring0.DivideByZero},
		{vector: ring0.Overflow}, {vector: ring0.X87FloatingPointException}, {vector: ring0.SIMDFloatingPointException},
		{vector: ring0.VirtualizationException}, {vector: ring0.AlignmentCheck},
		{vector: ring0.NMI, cr2: 0x5678, code: 2, user: true},
		{vector: ring0.DeviceNotAvailable}, {vector: ring0.DoubleFault}, {vector: ring0.MachineCheck}, {vector: 0x77},
	}
	regs := &arch.Registers{}
	regs.Rip, regs.Rsp = 0x401000, 0x7fff0000
	as := &addressSpace{machine: m, pageTables: pt}
	for i, v := range vecs {
		// PCIDs from the fifth vector on; the address space is active from
		// the third.
		hasGuestPCID = i >= 4
		if i == 2 {
			c.active.set(as)
		}
		c.cpuidFaultingEnable = i % 3 % 2
		emHost.vecs = []emVec{v}
		r := *regs
		opts := ring0.SwitchOpts{Registers: &r, PageTables: pt, FullRestore: i%2 == 1}
		var info linux.SignalInfo
		p("vector %#x", uint32(v.vector))
		emTry(func() {
			at, err := c.SwitchToUser(opts, &info)
			p("-> %s err=%s %s full=%t faulting=%d pcid=%d", at, emErr(err), emInfo(&info), c.FullRestore, c.cpuidFaultingEnable, as.pcid)
		})
		c.FullRestore = false
	}
	dropPCID(as.pcid)
	c.active.set(nil)
	hasGuestPCID = false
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
	m := &machine{}
	c := emBareVCPU(m, 0)
	c.vmxConfig.sandboxID = 0x5a
	kflags := uint64(ring0.KernelFlagsSet)
	type bpCase struct {
		name  string
		state uint32
		runs  []emRun
		errs  map[string][]unix.Errno
		now   []int64
		oom   int
		hook  func()
	}
	hlt := emRun{status: _SLIMVM_EXIT_HLT}
	cases := []bpCase{
		{name: "hlt", state: vCPUUser, runs: []emRun{hlt}},
		{name: "waiter", state: vCPUUser | vCPUWaiter, runs: []emRun{
			{errno: unix.EINTR}, {status: _SLIMVM_EXIT_INTR}, {status: _SLIMVM_EXIT_INTERNAL_ERROR}, hlt}},
		{name: "nmi", state: vCPUUser, runs: []emRun{{errno: unix.EFAULT}, hlt}},
		{name: "nmi-fail", state: vCPUUser, errs: map[string][]unix.Errno{"NMI": {unix.EINVAL}}, runs: []emRun{{errno: unix.EFAULT}}},
		{name: "enomem", state: vCPUUser, now: []int64{100}, runs: []emRun{{errno: unix.ENOMEM}, hlt}},
		{name: "enomem-again", state: vCPUUser, now: []int64{130, 150}, runs: []emRun{{errno: unix.ENOMEM}, {errno: unix.ENOMEM}, hlt}},
		{name: "enomem-expired", state: vCPUUser, now: []int64{300}, oom: 9, runs: []emRun{{errno: unix.ENOMEM}, hlt}},
		{name: "enomem-repeat", state: vCPUUser, now: []int64{310}, oom: 5, runs: []emRun{{errno: unix.ENOMEM}}},
		{name: "enomem-madvise", state: vCPUUser, errs: map[string][]unix.Errno{"madvise": {unix.EINVAL}}, runs: []emRun{{errno: unix.ENOMEM}}},
		{name: "enomem-time", state: vCPUUser, errs: map[string][]unix.Errno{"gettimeofday": {unix.EFAULT}}, runs: []emRun{{errno: unix.ENOMEM}}},
		{name: "run-failed", state: vCPUUser, runs: []emRun{{errno: unix.EINVAL}}},
		{name: "exception", state: vCPUUser, runs: []emRun{{status: _SLIMVM_EXIT_EXCEPTION}}},
		{name: "io", state: vCPUUser, runs: []emRun{{status: _SLIMVM_EXIT_IO}}},
		{name: "hypercall", state: vCPUUser, runs: []emRun{{status: _SLIMVM_EXIT_HYPERCALL}}},
		{name: "debug", state: vCPUUser, runs: []emRun{{status: _SLIMVM_EXIT_DEBUG}}},
		{name: "mmio", state: vCPUUser, runs: []emRun{{status: _SLIMVM_EXIT_MMIO}}},
		{name: "shutdown", state: vCPUUser, runs: []emRun{{status: _SLIMVM_EXIT_SHUTDOWN}}},
		{name: "fail-entry", state: vCPUUser, runs: []emRun{{status: _SLIMVM_EXIT_FAIL_ENTRY}}},
		{name: "msr-write", state: vCPUUser, runs: []emRun{{status: _SLIMVM_EXIT_MSR_WRITE}}},
		{name: "irq-window", state: vCPUUser, runs: []emRun{{status: _SLIMVM_EXIT_IRQ_WINDOW_OPEN}}},
		{name: "unknown", state: vCPUUser, runs: []emRun{{status: 0x77}}},
		{name: "bad-state", state: vCPUReady, runs: []emRun{hlt}},
		{name: "exit-waiter", state: vCPUUser, hook: func() { c.state.Store(vCPUUser | vCPUGuest | vCPUWaiter) }, runs: []emRun{hlt}},
		{name: "exit-bad-state", state: vCPUUser, hook: func() { c.state.Store(vCPUReady) }, runs: []emRun{hlt}},
	}
	for i, bc := range cases {
		emHost.runs = bc.runs
		emHost.errs = bc.errs
		emHost.now = bc.now
		emHost.runHook = bc.hook
		c.state.Store(bc.state)
		if bc.oom != 0 {
			c.OOMCount = bc.oom
		}
		ctx := &arch.UContext64{}
		mc := &ctx.MContext
		mc.Rax = uint64(uintptr(unsafe.Pointer(c)))
		mc.Rbx, mc.Rcx, mc.Rdx, mc.Rsi, mc.Rdi = 0x11, 0x12, 0x13, 0x14, 0x15
		mc.R8, mc.R9, mc.R10, mc.R11, mc.R12, mc.R13, mc.R14, mc.R15 = 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
		mc.Rbp, mc.Rsp, mc.Rip, mc.Eflags = 0x7ffe0100, 0x7ffe0000, 0x400100+uint64(i), 0x246|kflags
		p("bluepill %s", bc.name)
		emTry(func() { bluepillHandler(unsafe.Pointer(ctx)) })
		regs := c.CPU.Registers()
		p("state=%d exits=%d oom=%d/%d left=%d", c.state.Load(), c.guestExits.Load(), c.OOMCount, c.OOMLastTS, len(emHost.runs))
		p("ctx rax=%s rbx=%#x rcx=%#x rsp=%#x rbp=%#x rip=%#x r8=%#x r15=%#x eflags=%#x fp=%s",
			emSym(mc.Rax), mc.Rbx, mc.Rcx, mc.Rsp, mc.Rbp, mc.Rip, mc.R8, mc.R15, mc.Eflags, emSym(mc.Fpstate))
		p("cpu rip=%#x rsp=%#x eflags=%#x cs=%#x ds=%#x es=%#x ss=%#x", regs.Rip, regs.Rsp, regs.Eflags, regs.Cs, regs.Ds, regs.Es, regs.Ss)
	}
	emHost.runs, emHost.errs, emHost.now, emHost.runHook = nil, nil, nil, nil

	p("kernel hooks")
	regs := c.CPU.Registers()
	regs.Rip, regs.Rax, regs.Eflags = 0x5000, ^uint64(0), 0x3202
	c.KernelSyscall()
	regs.Rax = 3
	c.KernelSyscall()
	p("rip=%#x", regs.Rip)
	c.KernelException(ring0.Vector(bounce))
	p("eflags=%#x", regs.Eflags)
	c.KernelException(ring0.PageFault)
	p("eflags=%#x", regs.Eflags)
	emUnregVCPU(0)
}

// ---------------------------------------------------------------- part two

type emFile struct {
	memmap.File
	mem []byte
}

func (f *emFile) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeqOf(safemem.BlockFromSafeSlice(f.mem[fr.Start:fr.End])), nil
}

func (f *emFile) MemoryType() hostarch.MemoryType { return hostarch.MemoryTypeWriteBack }

func emDevice() *fd.FD {
	n, err := syscall.Open("/dev/null", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	return fd.New(n)
}

func emNew(sandbox string, cores int) *SlimVM {
	emTables = nil
	k, err := New(platform.Options{DeviceFile: emDevice(), SandboxID: sandbox, ApplicationCores: cores})
	if err != nil {
		p("new err=%s", emErr(err))
		return nil
	}
	emKeep = append(emKeep, k)
	m := k.machine
	emTables = append(emTables, emTable{"kernel", m.kernel.PageTables})
	p("machine sandbox=%#x vcpus=%d cores=%d regions=%d", m.sandboxID, m.maxVCPUs, m.applicationCores, len(m.memoryRegions))
	for _, r := range m.memoryRegions {
		p("region gpa=%#x size=%#x uaddr=%#x", r.guestPhysAddr, r.memorySize, r.userspaceAddr)
	}
	return k
}

// emGet acquires a vCPU for tid and names its allocations.
func emGet(k *SlimVM, tid uint64) *vCPU {
	emHost.tid = tid
	c := k.machine.Get()
	if _, ok := emName(uint64(uintptr(unsafe.Pointer(c)))); !ok {
		emReg(fmt.Sprintf("cpu%d", c.id), uint64(uintptr(unsafe.Pointer(c))), 1)
		emReg(fmt.Sprintf("state%d", c.id), uint64(uintptr(unsafe.Pointer(&c.state))), 4)
	}
	p("get tid=%d -> c%d state=%d tid=%d fs=%#x gs=%#x host=%d vmcall=%t", tid, c.id, c.state.Load(), c.tid.Load(), c.CPU.Registers().Fs_base, c.CPU.Registers().Gs_base, c.vmxConfig.vcpu, emVMCALL(c))
	return c
}

// emVMCALL reads the VMCALL flag of the kernel entry of c.
func emVMCALL(c *vCPU) bool {
	return reflect.ValueOf(&c.CPU).Elem().FieldByName("enableVMCALL").Uint() != 0
}

func newIDBitmap() bitmap.Bitmap { return bitmap.New(_SLIMVM_NR_VCPUS) }

func emEngineHost() {
	emLayout(48, 48)
	ring0.PhysicalAddressBits = 0
	emHost.feats = emFeatures()
	emHost.procs = 1
	physicalRegions = nil
}

func emEngines() {
	emEngineHost()
	emStep := func(name string, fn func()) {
		p("%s", name)
		emTry(fn)
	}

	// A machine whose TSS address is refused: global state comes up first.
	emHost.errs = map[string][]unix.Errno{"SET_TSS_ADDR": {unix.EINVAL}}
	p("engine tss-error")
	emNew("", 1)
	emHost.errs = nil
	p("ring0 vbits=%d pbits=%d max=%#x kstart=%#x vendor=%d pcid=%t", ring0.VirtualAddressBits, ring0.PhysicalAddressBits, ring0.MaximumUserAddress, ring0.KernelStartAddress, ring0.CPUVendor, hasGuestPCID)
	emPrintPhys()

	p("engine main")
	k := emNew("0123abcdef99", 1)
	m := k.machine
	p("platform unit=%#x min=%#x max=%#x conc=%d asio=%t coop=%t preempt=%t cpunums=%t", k.MapUnit(), k.MinUserAddress(), k.MaxUserAddress(), k.ConcurrencyCount(), k.SupportsAddressSpaceIO(), k.CooperativelySchedulesAddressSpace(), k.DetectsCPUPreemption(), k.HasCPUNumbers())
	k.HealthCheck()
	for _, a := range []uint64{0x1000, 0x8000000000, 0x7ffffffff000, 0x7fffffffe000} {
		emLookup("kernel", m.kernel.PageTables, a)
		emLookup("upper", m.upperSharedPageTables, uint64(ring0.KernelStartAddress)|a)
	}
	for _, name := range []string{"entries", "idt"} {
		for _, r := range emRanges {
			if r.name == name {
				emLookup("kernel", m.kernel.PageTables, r.base)
				emLookup("kernel", m.kernel.PageTables, uint64(ring0.KernelStartAddress)|r.base)
			}
		}
	}
	emStep("cpunums", func() { k.NumCPUs() })
	emStep("preempt-all", func() { k.PreemptAllCPUs() })
	emStep("preempt", func() { k.PreemptCPU(0) })

	c0 := emGet(k, 21)
	m.Put(c0)
	p("put c%d state=%d", c0.id, c0.state.Load())
	c0 = emGet(k, 21)
	m.Put(c0)
	c1 := emGet(k, 22)
	c2 := emGet(k, 23)
	m.Put(c1)
	m.Put(c2)

	// Address spaces.
	file := emAligned("file", 0x10000)
	as, err := k.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		panic(err)
	}
	kas := as.(*addressSpace)
	emTables = append(emTables, emTable{"as", kas.pageTables})
	p("mapfile err=%s", emErr(as.MapFile(0x400000, &emFile{mem: file}, memmap.FileRange{Start: 0, End: 0x4000}, hostarch.ReadWrite, false)))
	emLookup("as", kas.pageTables, 0x400000)
	emLookup("as", kas.pageTables, 0x403000)
	emLookup("as", kas.pageTables, 0x404000)
	p("mapfile again err=%s", emErr(as.MapFile(0x401000, &emFile{mem: file}, memmap.FileRange{Start: 0x8000, End: 0xa000}, hostarch.Read, true)))
	emLookup("as", kas.pageTables, 0x401000)
	emLookup("as", kas.pageTables, 0x402000)
	as.Unmap(0x402000, 0x1000)
	p("unmapped")
	emLookup("as", kas.pageTables, 0x402000)
	emLookup("as", kas.pageTables, 0x403000)

	// Contexts.
	pc := k.NewContext(nil)
	mm := &emMM{as: as}
	ac := arch.New(arch.AMD64)
	r := &ac.StateData().Regs
	r.Rip, r.Rsp, r.Rax = 0x401000, 0x7fff0000, 39
	sw := func(name string, vecs ...emVec) {
		emHost.vecs = vecs
		p("switch %s", name)
		emTry(func() {
			info, at, err := pc.Switch(nil, mm, ac, -1)
			s := "nil"
			if info != nil {
				s = emInfo(info)
			}
			p("-> %s err=%s %s pcid=%d left=%d", at, emErr(err), s, kas.pcid, len(emHost.vecs))
		})
	}
	emHost.tid = 21
	sw("syscall", emVec{vector: ring0.Syscall})
	sw("again", emVec{vector: ring0.Syscall})
	sw("fault", emVec{vector: ring0.PageFault, cr2: 0x404000, code: 2, user: true})
	sw("breakpoint", emVec{vector: ring0.Breakpoint})
	sw("after-breakpoint", emVec{vector: ring0.Syscall})
	sw("gpf", emVec{vector: ring0.GeneralProtectionFault})
	mm.ins = []byte{0x0f, 0x0b}
	sw("gpf-ud", emVec{vector: ring0.GeneralProtectionFault})
	pc.Interrupt()
	sw("interrupted")
	emHost.tid = 22
	sw("other-thread", emVec{vector: ring0.Syscall})
	pc.(*context).NotifyInterrupt()
	pc.Preempt()
	sw("preempted", emVec{vector: ring0.Syscall})
	pc.Release()

	// Invalidation bounces an active vCPU in user mode.
	c1.active.set(kas)
	p("touch %t %t", kas.Touch(c1), kas.Touch(c1))
	c1.state.Store(vCPUUser | vCPUGuest)
	c1.tid.Store(22)
	emHost.waitHook = func() {
		c1.state.Store(vCPUReady)
		c1.userExits.Add(1)
	}
	p("invalidate")
	kas.Invalidate()
	emHost.waitHook = nil
	c1.active.set(nil)
	p("state=%d", c1.state.Load())

	pcid := kas.pcid
	as.Release()
	p("released pcid=%d cached=%t len=%d", pcid, pcidCache[len(pcidCache)-1] == pcid, len(pcidCache))
	emLookup("as", kas.pageTables, 0x400000)

	// The vCPU limit: every vCPU is busy, so Get steals c2 alone.
	m.vCPUs[21].state.Store(vCPUUser)
	m.vCPUs[22].state.Store(vCPUUser)
	got := emGet(k, 24)
	m.Put(got)
	m.vCPUs[21].state.Store(vCPUReady)
	m.vCPUs[22].state.Store(vCPUReady)

	p("destroy")
	m.Destroy()
	for _, tid := range []uint64{21, 22, 24} {
		c := m.vCPUs[tid]
		p("destroyed tid=%d c%d vmcall=%t state=%d", tid, c.id, emVMCALL(c), c.state.Load())
	}
	for i := 0; i < 3; i++ {
		emUnregVCPU(i)
	}

	// A second machine reuses the global state; its vCPU creation fails.
	p("engine second")
	emHost.procs = 2
	k = emNew("zz", 4)
	emHost.errs = map[string][]unix.Errno{"CREATE_VCPU": {unix.EINVAL}}
	emHost.tid = 31
	emTry(func() { k.machine.Get() })
	emHost.errs = nil
	id, err := k.machine.allocatedVCPUIDs.FirstZero(0)
	p("first free id=%d err=%s", id, emErr(err))
}
