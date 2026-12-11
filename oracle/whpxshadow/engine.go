//go:build ignore

// Engine scenarios of the whpx golden (see emit.go). emBE is a
// single-threaded scripted backend. A run pops one action of the scenario
// script and emulates the stub: it writes the CommPage as the stub would
// and fills the exit context. Every backend call prints one "be" line.

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/arch/fpu"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

type emMem struct {
	name string
	base uintptr
	size uintptr
	keep []byte
}

type emVP struct {
	regs   map[uint32][2]uint64
	xsave  []byte
	tscOff uint64
}

type emAct struct {
	kind    string
	a, b, c uint64
}

type emBE struct {
	log       *bytes.Buffer
	feats     hostFeatures
	createErr error
	dropXsave uint64
	paBits    uint32
	layout    *xsaveLayout
	xcomp     uint64
	mems      []emMem
	nh, nx    int
	vps       map[uint32]*emVP
	script    []emAct
	counter   uint64
	plat      *Platform
	vpErr     map[uint32]bool
	tscOffs   map[uint32]uint64
	smallOnce bool
	cancels   int
}

func newEmBE() *emBE {
	return &emBE{
		log: &bytes.Buffer{},
		feats: hostFeatures{
			hypervisorPresent:   true,
			physicalAddressBits: 48,
			xsaveFeatures: xsaveFeatXsave | xsaveFeatXsaveopt | xsaveFeatAvx | xsaveFeatAvx2 | xsaveFeatFma |
				xsaveFeatAvx512 | xsaveFeatAvx512DQ | xsaveFeatXsaveComp | xsaveFeatXsaveSupervisor | xsaveFeatAmxTile,
			fsgsbaseSupport: true,
		},
		layout:  emLayout("intel"),
		xcomp:   0xe4 | 1<<8 | 1<<11 | 1<<12,
		vps:     map[uint32]*emVP{},
		vpErr:   map[uint32]bool{},
		tscOffs: map[uint32]uint64{},
		counter: 0x100000,
	}
}

func (b *emBE) pf(format string, a ...any) { fmt.Fprintf(b.log, format+"\n", a...) }

// alloc returns size bytes aligned to align and names them.
func (b *emBE) alloc(prefix string, size, align uintptr) []byte {
	buf := make([]byte, size+align)
	off := uintptr(0)
	if rem := uintptr(unsafe.Pointer(&buf[0])) & (align - 1); rem != 0 {
		off = align - rem
	}
	mem := buf[off : off+size : off+size]
	n := &b.nh
	if prefix == "x" {
		n = &b.nx
	}
	name := fmt.Sprintf("%s%d", prefix, *n)
	*n++
	b.mems = append(b.mems, emMem{name: name, base: uintptr(unsafe.Pointer(&mem[0])), size: size, keep: buf})
	return mem
}

func (b *emBE) host(addr uintptr) string {
	for _, m := range b.mems {
		if addr >= m.base && addr < m.base+m.size {
			return fmt.Sprintf("%s+%#x", m.name, addr-m.base)
		}
	}
	return fmt.Sprintf("?%#x", addr)
}

func (b *emBE) features() (hostFeatures, error) {
	b.pf("be features")
	return b.feats, nil
}

func (b *emBE) createPartition(cfg partitionConfig) (partitionInfo, error) {
	b.pf("be createPartition vp=%d pa=%d xs=%#x clr=%#x", cfg.vpCount, cfg.physicalAddressBits, cfg.xsaveFeatures, cfg.clearProcFeatures)
	if b.createErr != nil {
		return partitionInfo{}, b.createErr
	}
	info := partitionInfo{vpCount: cfg.vpCount, physicalAddressBits: cfg.physicalAddressBits, xsaveFeatures: cfg.xsaveFeatures &^ b.dropXsave}
	if b.paBits != 0 {
		info.physicalAddressBits = b.paBits
	}
	return info, nil
}

func (b *emBE) closePartition() error {
	b.pf("be closePartition")
	return nil
}

func (b *emBE) allocHost(size uintptr) ([]byte, error) {
	mem := b.alloc("h", size, ptSlabSize)
	b.pf("be allocHost %#x -> %s", size, b.host(uintptr(unsafe.Pointer(&mem[0]))))
	return mem, nil
}

func (b *emBE) freeHost(mem []byte) error {
	b.pf("be freeHost %s %#x", b.host(uintptr(unsafe.Pointer(&mem[0]))), len(mem))
	return nil
}

func (b *emBE) mapGPA(host uintptr, gpa, size uint64, flags uint32) error {
	b.pf("be mapGPA %s %#x %#x %d", b.host(host), gpa, size, flags)
	return nil
}

func (b *emBE) unmapGPA(gpa, size uint64) error {
	b.pf("be unmapGPA %#x %#x", gpa, size)
	return nil
}

func (b *emBE) createVP(index uint32) error {
	b.pf("be createVP %d", index)
	if b.vpErr[index] {
		b.vpErr[index] = false
		return fmt.Errorf("fake: create virtual processor %d refused", index)
	}
	_, end, err := b.layout.compactedOffsets(b.xcomp)
	if err != nil {
		return err
	}
	vp := &emVP{regs: map[uint32][2]uint64{}, xsave: make([]byte, end), tscOff: 0x7000000}
	if off, ok := b.tscOffs[index]; ok {
		vp.tscOff = off
	}
	binary.LittleEndian.PutUint32(vp.xsave[fxOffMXCSR:], 0x1F80)
	binary.LittleEndian.PutUint32(vp.xsave[fxOffMXCSRMask:], 0xFFFF)
	binary.LittleEndian.PutUint64(vp.xsave[xsaveOffXcompBV:], b.xcomp|xcompBVCompacted)
	b.vps[index] = vp
	return nil
}

func (b *emBE) deleteVP(index uint32) error {
	b.pf("be deleteVP %d", index)
	delete(b.vps, index)
	return nil
}

func (b *emBE) comm(index uint32) *CommPage { return b.plat.kernel.commPage(int(index)) }

func emPutExitX64(exit []byte, reason uint32, cpl uint16, rip uint64) {
	clear(exit)
	binary.LittleEndian.PutUint32(exit[x64ExitOffReason:], reason)
	binary.LittleEndian.PutUint16(exit[x64ExitOffExecState:], cpl)
	binary.LittleEndian.PutUint64(exit[x64ExitOffRip:], rip)
}

func (b *emBE) run(index uint32, exit []byte) error {
	vp := b.vps[index]
	var c *CommPage
	if b.plat != nil {
		c = b.comm(index)
		var rs []string
		for i := 0; i < 16; i++ {
			rs = append(rs, fmt.Sprintf("%x", c.Regs[i]))
		}
		b.pf("be run %d flags=%#x reason=%d root=%#x pc=%#x sp=%#x ps=%#x cs=%#x ss=%#x tls=%#x gs=%#x regs=%s rip=%#x",
			index, c.Flags.Load(), c.ExitReason.Load(), c.Root, c.PC, c.SP, c.Pstate, c.CS, c.SS, c.TLS, c.GSBase,
			strings.Join(rs, ","), vp.regs[x64RegRip][0])
	} else {
		b.pf("be run %d rip=%#x", index, vp.regs[x64RegRip][0])
	}
	if len(b.script) == 0 {
		return fmt.Errorf("fake: no script for run")
	}
	act := b.script[0]
	b.script = b.script[1:]
	b.pf("be act %s %#x %#x %#x", act.kind, act.a, act.b, act.c)
	rip := vp.regs[x64RegRip][0]
	var code uint64
	var s *x64Stubs
	if b.plat != nil {
		code = b.plat.kernel.layout.code()
		s = b.plat.kernel.x64
	}
	switch act.kind {
	case "hltadv":
		emPutExitX64(exit, x64ExitHalt, 0, rip+1)
		vp.regs[x64RegRip] = [2]uint64{rip + 1}
	case "hltat":
		emPutExitX64(exit, x64ExitHalt, 0, rip)
		vp.regs[x64RegRip] = [2]uint64{rip + 1}
	case "syscall", "cancelspill":
		c.Regs[0] = act.a
		c.Regs[1] = c.PC + act.b
		c.Regs[11] = c.Pstate
		if act.c != 0 {
			c.Regs[7] = act.c
		}
		if b.plat.fsgsbase {
			c.TLS = 0x7f0000001000
			c.GSBase = 0
		}
		c.ExitReason.Store(uint32(ExitSyscall))
		at := code + uint64(s.HltSyscall)
		if act.kind == "syscall" {
			if b.plat.haltExitAtInsn {
				emPutExitX64(exit, x64ExitHalt, 0, at)
			} else {
				emPutExitX64(exit, x64ExitHalt, 0, at+1)
			}
		} else {
			emPutExitX64(exit, x64ExitCanceled, 0, at)
		}
		vp.regs[x64RegRip] = [2]uint64{at + 1}
	case "exception":
		c.Vector, c.ESR, c.FaultAddr = act.a, act.b, act.c
		c.ExitReason.Store(uint32(ExitException))
		at := code + uint64(s.HltException)
		emPutExitX64(exit, x64ExitHalt, 0, at+1)
		vp.regs[x64RegRip] = [2]uint64{at + 1}
	case "kfault":
		c.Vector = act.a
		c.ExitReason.Store(uint32(ExitKernelFault))
		emPutExitX64(exit, x64ExitHalt, 0, code+uint64(s.HltKernel)+1)
	case "canceluser":
		for i, n := range []uint32{x64RegRax, x64RegRcx, x64RegRdx, x64RegRbx} {
			vp.regs[n] = [2]uint64{c.Regs[i] + act.a}
		}
		vp.regs[x64RegRsp] = [2]uint64{c.SP}
		vp.regs[x64RegRip] = [2]uint64{c.PC + act.b}
		vp.regs[x64RegRflags] = [2]uint64{c.Pstate}
		emPutExitX64(exit, x64ExitCanceled, 3, c.PC+act.b)
	case "cancelk":
		emPutExitX64(exit, x64ExitCanceled, 0, code+act.a)
	case "memfault":
		for i, n := range []uint32{x64RegRax, x64RegRcx, x64RegRdx, x64RegRbx} {
			vp.regs[n] = [2]uint64{c.Regs[i]}
		}
		vp.regs[x64RegRsp] = [2]uint64{c.SP}
		vp.regs[x64RegRip] = [2]uint64{c.PC}
		vp.regs[x64RegRflags] = [2]uint64{c.Pstate}
		emPutExitX64(exit, x64ExitMemoryAccess, uint16(act.c>>8), c.PC)
		binary.LittleEndian.PutUint32(exit[x64ExitOffMemInfo:], uint32(act.c&0xff))
		binary.LittleEndian.PutUint64(exit[x64ExitOffMemGpa:], act.a)
		binary.LittleEndian.PutUint64(exit[x64ExitOffMemGva:], act.b)
	case "fatal":
		emPutExitX64(exit, x64ExitUnrecoverable, 0, 0x1234)
	case "runerr":
		return fmt.Errorf("fake: run failed")
	default:
		panic("unknown action " + act.kind)
	}
	return nil
}

func (b *emBE) cancel(index uint32) error {
	b.pf("be cancel %d", index)
	b.cancels++
	return nil
}

func (b *emBE) flushProcessWriteBuffers() { b.pf("be flush") }

func (b *emBE) regValue(index uint32, name uint32) [2]uint64 {
	vp := b.vps[index]
	switch name {
	case x64RegTsc:
		return [2]uint64{b.counter + vp.tscOff}
	case x64RegTscVirtualOffset:
		return [2]uint64{vp.tscOff}
	}
	return vp.regs[name]
}

func (b *emBE) getRegs(index uint32, rb *regBatch) error {
	names, vals := rb.view()
	var ns []string
	for i, n := range names {
		v := b.regValue(index, n)
		binary.LittleEndian.PutUint64(vals[i*regValueSize:], v[0])
		binary.LittleEndian.PutUint64(vals[i*regValueSize+8:], v[1])
		ns = append(ns, fmt.Sprintf("%#x", n))
	}
	b.pf("be getRegs %d %s", index, strings.Join(ns, ","))
	return nil
}

func (b *emBE) setRegs(index uint32, rb *regBatch) error {
	names, vals := rb.view()
	vp := b.vps[index]
	var ns []string
	for i, n := range names {
		lo := binary.LittleEndian.Uint64(vals[i*regValueSize:])
		hi := binary.LittleEndian.Uint64(vals[i*regValueSize+8:])
		vp.regs[n] = [2]uint64{lo, hi}
		if hi != 0 {
			ns = append(ns, fmt.Sprintf("%#x=%#x:%#x", n, lo, hi))
		} else {
			ns = append(ns, fmt.Sprintf("%#x=%#x", n, lo))
		}
	}
	b.pf("be setRegs %d %s", index, strings.Join(ns, ","))
	return nil
}

func (b *emBE) getXsave(index uint32, buf []byte) (int, error) {
	vp := b.vps[index]
	b.pf("be getXsave %d %d", index, len(buf))
	if b.smallOnce || len(buf) < len(vp.xsave) {
		b.smallOnce = false
		return len(vp.xsave), fmt.Errorf("%w: %d bytes needed", errXsaveBufferSmall, len(vp.xsave))
	}
	return copy(buf, vp.xsave), nil
}

func (b *emBE) setXsave(index uint32, buf []byte) error {
	b.pf("be setXsave %d %d %s", index, len(buf), emSha(buf)[:16])
	b.vps[index].xsave = append([]byte(nil), buf...)
	return nil
}

// emFile is a transient memmap.File that names its host blocks directly.
type emFile struct {
	memmap.File
	mem   []byte
	split uint64
}

func (f *emFile) hostBlocks(fr memmap.FileRange, _ hostarch.AccessType) ([]hvcommon.HostBlock, error) {
	s := f.mem[fr.Start:fr.End]
	if f.split == 0 || f.split >= uint64(len(s)) {
		return []hvcommon.HostBlock{{Addr: uintptr(unsafe.Pointer(&s[0])), Len: uintptr(len(s)), Slice: s}}, nil
	}
	a, c := s[:f.split], s[f.split:]
	return []hvcommon.HostBlock{
		{Addr: uintptr(unsafe.Pointer(&a[0])), Len: uintptr(len(a)), Slice: a},
		{Addr: uintptr(unsafe.Pointer(&c[0])), Len: uintptr(len(c)), Slice: c},
	}, nil
}

// emChunked is a memory file whose whole host range stays mapped.
type emChunked struct {
	memmap.File
	mem []byte
}

func (f *emChunked) TotalSize() uint64 { return uint64(len(f.mem)) }

func (f *emChunked) MapInternal(fr memmap.FileRange, _ hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeqOf(safemem.BlockFromSafeSlice(f.mem[fr.Start:fr.End])), nil
}

type emMM struct {
	platform.MemoryManager
	as platform.AddressSpace
}

func (m *emMM) AddressSpace() platform.AddressSpace { return m.as }

func emOpts(b *emBE, procs int) Options {
	return Options{
		processors:  procs,
		xsaveLayout: b.layout,
		fpLimit:     2696,
		hostCounter: func() uint64 {
			v := b.counter
			b.counter += 2
			return v
		},
		counterCalibWait: func() {
			time.Sleep(6 * time.Millisecond)
			b.counter += 1000
		},
	}
}

// emNewAC returns an amd64 context with a deterministic FP image of size n.
func emNewAC(n int, fa, fb byte) *arch.Context64 {
	ac := arch.New(arch.AMD64)
	img := make([]byte, n)
	emFill(img, fa, fb)
	if n >= xsaveHeaderEnd {
		binary.LittleEndian.PutUint64(img[xsaveOffXstateBV:], 0xe7)
		binary.LittleEndian.PutUint64(img[xsaveOffXcompBV:], 0)
		clear(img[xsaveOffXcompBV+8 : xsaveHeaderEnd])
	}
	binary.LittleEndian.PutUint32(img[fxOffMXCSR:], 0x1f80)
	*ac.FloatingPointData() = fpu.State(img)
	r := &ac.StateData().Regs
	r.Rip, r.Rsp, r.Rax, r.Rdi, r.R11 = 0x400000, 0x7ffff000, 1, 2, 0x246
	r.Rcx = r.Rip
	r.Eflags = 0x246
	return ac
}

func emSwitch(b *emBE, w *strings.Builder, label string, c *Context, mm *emMM, ac *arch.Context64) {
	fmt.Fprintf(b.log, "switch %s\n", label)
	sig, at, err := c.Switch(nil, mm, ac, 0)
	r := &ac.StateData().Regs
	s := "-"
	if sig != nil {
		s = fmt.Sprintf("%d/%d/%#x", sig.Signo, sig.Code, sig.Addr())
	}
	fmt.Fprintf(b.log, "result %s %s %s rip=%#x rax=%#x rcx=%#x rdi=%#x r11=%#x rsp=%#x fl=%#x orig=%#x cs=%#x ss=%#x fs=%#x gs=%#x fp=%s\n",
		emErr(err), s, emAccess(at), r.Rip, r.Rax, r.Rcx, r.Rdi, r.R11, r.Rsp, r.Eflags, r.Orig_rax, r.Cs, r.Ss, r.Fs_base, r.Gs_base,
		emSha([]byte(*ac.FloatingPointData()))[:16])
}

func emSummary(b *emBE, p *Platform) {
	off, gen, ok := p.GuestCounterState()
	b.pf("platform vps=%d gpaBits=%d gpaEnd=%#x fsgs=%d auto=%d atInsn=%d xcr0=%#x xs=%#x clr=%#x fp=%d root=%#x vdso=%d off=%#x gen=%d ok=%d reason=%q cc=%d",
		p.vpCount, p.gpaBits, p.gpaEnd, emBool(p.fsgsbase), emBool(p.haltAutoResume), emBool(p.haltExitAtInsn), p.vec.xcr0,
		p.vec.xsaveFeatures, p.vec.clearProcFeatures, p.fpSize, p.kernel.pt.CR3(false, 0), emBool(p.SupportsHostVDSO()),
		uint64(off), gen, emBool(ok), p.counterCalibReason(), p.ConcurrencyCount())
}

// emSortUnmaps sorts each run of consecutive "be unmapGPA" lines.
// hvcommon.RegionMap.Close walks a map, so Go prints them in map order;
// sorting records one fixed order without dropping a call.
func emSortUnmaps(s string) string {
	lines := strings.SplitAfter(s, "\n")
	for i := 0; i < len(lines); {
		j := i
		for j < len(lines) && strings.HasPrefix(lines[j], "be unmapGPA ") {
			j++
		}
		if j > i {
			sort.Strings(lines[i:j])
			i = j
		} else {
			i++
		}
	}
	return strings.Join(lines, "")
}

// emScenario runs fn until the halt probe's cancel timer did not fire, so the
// output does not depend on scheduling, then prints the log.
func emScenario(name string, fn func() *emBE) {
	for try := 0; ; try++ {
		b := fn()
		if b.cancels == 0 || try == 4 {
			p("scenario %s", name)
			emOut.WriteString(emSortUnmaps(b.log.String()))
			return
		}
	}
}

func emEngine() {
	cpuid.Initialize()
	// Boot, map, switch, and close on two processors.
	emScenario("main", func() *emBE {
		b := newEmBE()
		b.script = []emAct{{kind: "hltadv"}, {kind: "hltadv"}}
		emHostFSGS = true
		pl, err := newPlatform(b, emOpts(b, 2))
		b.pf("newPlatform %s", emErr(err))
		if err != nil {
			return b
		}
		b.plat = pl
		emSummary(b, pl)
		asi, err := pl.NewAddressSpace(platform.AddressSpaceOptions{})
		b.pf("newAddressSpace %s", emErr(err))
		as := asi.(*AddressSpace)
		b.pf("as id=%d root=%#x", as.id, as.rootValue())
		tf := &emFile{mem: b.alloc("x", 0x10000, 0x1000), split: 0x3000}
		cf := &emChunked{mem: b.alloc("x", 0x400000, 0x200000)}
		b.pf("mapfile %s", emErr(as.MapFile(0x400000, tf, memmap.FileRange{Start: 0, End: 0x8000}, hostarch.ReadExecute, false)))
		b.pf("mapfile %s", emErr(as.MapFile(0x7fff0000, cf, memmap.FileRange{Start: 0x200000, End: 0x210000}, hostarch.ReadWrite, false)))
		b.pf("mapfile %s", emErr(as.MapFile(0x600000, cf, memmap.FileRange{Start: 0, End: 0x200000}, hostarch.ReadWrite, false)))
		b.pf("mapfile %s", emErr(as.MapFile(0x401000, tf, memmap.FileRange{Start: 0x8000, End: 0x9000}, hostarch.Read, false)))
		b.pf("mapfile %s", emErr(as.MapFile(0x401001, tf, memmap.FileRange{Start: 0x8000, End: 0x9000}, hostarch.Read, false)))
		b.pf("mapfile %s", emErr(as.MapFile(0x800000000000, tf, memmap.FileRange{Start: 0, End: 0x1000}, hostarch.Read, false)))
		b.pf("as gen=%d", as.gen.Load())
		mm := &emMM{as: as}
		c := pl.NewContext(nil).(*Context)
		ac := emNewAC(pl.fpSize, 3, 7)
		var w strings.Builder
		b.script = append(b.script,
			emAct{kind: "syscall", a: 39, b: 0x12},
			emAct{kind: "syscall", a: 1, b: 0x20, c: 0x99},
			emAct{kind: "exception", a: 14, b: 6, c: 0x7fff0008},
			emAct{kind: "exception", a: 3},
			emAct{kind: "exception", a: 6},
			emAct{kind: "cancelk", a: 0x5},
			emAct{kind: "syscall", a: 60, b: 2},
			emAct{kind: "canceluser", a: 0x10, b: 4},
			emAct{kind: "memfault", a: 0x123000, b: 0x401000, c: 0x30d},
			emAct{kind: "cancelspill", a: 7, b: 2},
		)
		emSwitch(b, &w, "fast", c, mm, ac)
		emSwitch(b, &w, "auto", c, mm, ac)
		ac.StateData().Regs.Rcx = 0
		emSwitch(b, &w, "iret-pf", c, mm, ac)
		emSwitch(b, &w, "brk", c, mm, ac)
		c.FullStateChanged()
		ac.StateData().Regs.Fs_base = 0x7f00000a0000
		emSwitch(b, &w, "ud-full", c, mm, ac)
		emSwitch(b, &w, "entry-cancel", c, mm, ac)
		emSwitch(b, &w, "user-cancel", c, mm, ac)
		emSwitch(b, &w, "memfault", c, mm, ac)
		ac.StateData().Regs.Gs_base = 0x7f00000b0000
		emSwitch(b, &w, "spill-cancel", c, mm, ac)
		b.pf("pull %s", emErr(c.PullFullState(as, ac)))
		b.pf("fp %s", emSha([]byte(*ac.FloatingPointData()))[:16])
		ac.StateData().Regs.Rip = 0x800000000000
		emSwitch(b, &w, "badrip", c, mm, ac)
		ac.StateData().Regs.Rip = 0x400000
		ac.StateData().Regs.Cs = 0x10
		emSwitch(b, &w, "badcs", c, mm, ac)
		ac.StateData().Regs.Cs = 0x33
		c.Interrupt()
		emSwitch(b, &w, "interrupted", c, mm, ac)
		b.script = append(b.script, emAct{kind: "kfault", a: 13})
		emSwitch(b, &w, "kfault", c, mm, ac)
		b.script = append(b.script, emAct{kind: "fatal"})
		emSwitch(b, &w, "fatal", c, mm, ac)
		b.script = append(b.script, emAct{kind: "runerr"})
		emSwitch(b, &w, "runerr", c, mm, ac)
		b.script = append(b.script, emAct{kind: "syscall", a: 0, b: 2})
		emSwitch(b, &w, "after-err", c, mm, ac)
		b.vps[1].tscOff += 500000
		pl.CheckCounterDrift()
		off, gen, ok := pl.GuestCounterState()
		b.pf("drift off=%#x gen=%d ok=%d", uint64(off), gen, emBool(ok))
		b.pf("barrier %s", emErr(pl.GlobalMemoryBarrier()))
		as.Unmap(0x400000, 0x2000)
		b.pf("as gen=%d", as.gen.Load())
		as.Unmap(0x600000, 0x1000)
		as.Unmap(0x7fff0000, 0x10000)
		c.Release()
		as.Release()
		emSwitch(b, &w, "released", c, mm, ac)
		b.pf("close %s", emErr(pl.Close()))
		b.pf("close %s", emErr(pl.Close()))
		return b
	})

	// One processor, two contexts: the second takes the first's FP state out.
	emScenario("share", func() *emBE {
		b := newEmBE()
		emHostFSGS = false
		b.script = []emAct{{kind: "hltat"}, {kind: "hltat"}}
		pl, err := newPlatform(b, emOpts(b, 1))
		b.pf("newPlatform %s", emErr(err))
		if err != nil {
			return b
		}
		b.plat = pl
		emSummary(b, pl)
		asi, _ := pl.NewAddressSpace(platform.AddressSpaceOptions{})
		as := asi.(*AddressSpace)
		mm := &emMM{as: as}
		ca := pl.NewContext(nil).(*Context)
		cb := pl.NewContext(nil).(*Context)
		aa := emNewAC(pl.fpSize, 11, 5)
		ab := emNewAC(pl.fpSize, 200, 3)
		var w strings.Builder
		b.script = append(b.script, emAct{kind: "syscall", a: 1, b: 2}, emAct{kind: "syscall", a: 2, b: 2},
			emAct{kind: "syscall", a: 3, b: 2}, emAct{kind: "syscall", a: 4, b: 2})
		emSwitch(b, &w, "a1", ca, mm, aa)
		emSwitch(b, &w, "b1", cb, mm, ab)
		b.pf("pullA %s %s", emErr(ca.PullFullState(as, aa)), emSha([]byte(*aa.FloatingPointData()))[:16])
		emSwitch(b, &w, "a2", ca, mm, aa)
		emSwitch(b, &w, "a3", ca, mm, aa)
		b.pf("pullB %s %s", emErr(cb.PullFullState(as, ab)), emSha([]byte(*ab.FloatingPointData()))[:16])
		as2i, _ := pl.NewAddressSpace(platform.AddressSpaceOptions{})
		as2 := as2i.(*AddressSpace)
		b.script = append(b.script, emAct{kind: "syscall", a: 5, b: 2})
		emSwitch(b, &w, "b-as2", cb, &emMM{as: as2}, ab)
		as.Release()
		as2.Release()
		b.pf("close %s", emErr(pl.Close()))
		return b
	})

	// Startup failures and variants.
	type variant struct {
		name string
		set  func(b *emBE, o *Options)
	}
	for _, v := range []variant{
		{"nohv", func(b *emBE, o *Options) { b.feats.hypervisorPresent = false }},
		{"noxsave", func(b *emBE, o *Options) { b.feats.xsaveFeatures = 0 }},
		{"createfail", func(b *emBE, o *Options) { b.createErr = fmt.Errorf("fake: partition refused") }},
		{"dropavx", func(b *emBE, o *Options) { b.dropXsave = xsaveFeatAvx }},
		{"vpfail", func(b *emBE, o *Options) { b.vpErr[0] = true }},
		{"smallxsave", func(b *emBE, o *Options) { b.smallOnce = true }},
		{"skew", func(b *emBE, o *Options) { b.tscOffs[1] = 0x9000000 }},
		{"noavx", func(b *emBE, o *Options) { o.fpLimit = 576 }},
		{"pabits", func(b *emBE, o *Options) { b.paBits = 37; b.feats.physicalAddressBits = 0 }},
		{"nocalib", func(b *emBE, o *Options) { o.skipCounterCalib = true; o.skipHaltProbe = true; o.processors = 3 }},
		{"hltstay", func(b *emBE, o *Options) { b.script = []emAct{{kind: "hltat"}, {kind: "hltadv"}} }},
	} {
		emScenario(v.name, func() *emBE {
			b := newEmBE()
			emHostFSGS = false
			b.script = []emAct{{kind: "hltadv"}, {kind: "hltadv"}}
			o := emOpts(b, 2)
			v.set(b, &o)
			pl, err := newPlatform(b, o)
			b.pf("newPlatform %s", emErr(err))
			if err == nil {
				b.plat = pl
				emSummary(b, pl)
				b.pf("close %s", emErr(pl.Close()))
			}
			return b
		})
	}
	_ = linux.SIGSEGV
}
