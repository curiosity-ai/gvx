//go:build ignore

// Emitter for the amd64 shadow build of pkg/ring0 (see golden_ring0.go).
// Addresses differ per run, so the CPU lines print them relative to the
// kernel entry or as equality checks.

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"unsafe"

	"z.gfire.dev/gvx/pkg/cpuid"
)

// ring0ShadowXCR0 is what the xgetbv stub returns: x87, SSE, AVX, MPX, and
// AVX-512, plus the bits Init masks out (9, 17, 18).
var ring0ShadowXCR0 uintptr = 0x2ff | 1<<9 | 1<<17 | 1<<18

var w *bufio.Writer

func p(format string, v ...any) {
	fmt.Fprintf(w, format, v...)
	w.WriteByte('\n')
}

var ring0Features = []cpuid.Feature{
	cpuid.X86FeatureSMEP, cpuid.X86FeatureSMAP, cpuid.X86FeatureUMIP, cpuid.X86FeaturePCID,
	cpuid.X86FeatureXSAVE, cpuid.X86FeatureOSXSAVE, cpuid.X86FeatureXSAVEOPT, cpuid.X86FeatureFSGSBase,
	cpuid.X86FeatureLA57,
}

func ring0FS(vbits, pbits uint32, mask int) cpuid.FeatureSet {
	s := cpuid.Static{}
	s.Set(cpuid.In{Eax: 0}, cpuid.Out{Eax: 0xd})
	s.Set(cpuid.In{Eax: 0x80000000}, cpuid.Out{Eax: 0x80000008})
	s.Set(cpuid.In{Eax: 0x80000008}, cpuid.Out{Eax: vbits<<8 | pbits})
	s.Set(cpuid.In{Eax: 0xd}, cpuid.Out{Eax: 0x2e7, Edx: 0})
	for i, f := range ring0Features {
		if mask&(1<<i) != 0 {
			s = s.Add(f)
		}
	}
	return s.ToFeatureSet()
}

func globals(tag string) {
	var c CPU
	p("%s %d %d %d %d %d %t %t %t %t %t %t %t %t %d %d %d %d %d", tag, VirtualAddressBits, PhysicalAddressBits, UserspaceSize,
		MaximumUserAddress, KernelStartAddress, hasSMEP, hasSMAP, hasUMIP, hasPCID, hasXSAVEOPT, hasXSAVE, hasFSGSBASE, hasLA57,
		validXCR0Mask, localXCR0, c.CR0(), c.CR4(), c.EFER())
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w = bufio.NewWriter(f)
	// fpu.NewState in CPU.Init sizes its buffer from the host.
	cpuid.Initialize()
	defer func() {
		w.Flush()
		f.Close()
	}()

	p("sel %d %d %d %d %d %d", Kcode, Kdata, Ucode32, Udata, Ucode64, Tss)
	p("flags %d %d %d %d", KernelFlagsSet, UserFlagsSet, KernelFlagsClear, UserFlagsClear)
	p("vec %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d", DivideByZero, Debug, NMI, Breakpoint, Overflow,
		BoundRangeExceeded, InvalidOpcode, DeviceNotAvailable, DoubleFault, CoprocessorSegmentOverrun, InvalidTSS, SegmentNotPresent,
		StackSegmentFault, GeneralProtectionFault, PageFault, X87FloatingPointException, AlignmentCheck, MachineCheck,
		SIMDFloatingPointException, VirtualizationException, SecurityException, SyscallInt80, Syscall)
	p("sys %d %d %d", SyscallExit, SyscallExitGroup, SyscallRedPill)
	p("segflags %d %d %d %d %d %d %d %d %d %d", SegmentDescriptorAccess, SegmentDescriptorWrite, SegmentDescriptorExpandDown,
		SegmentDescriptorExecute, SegmentDescriptorSystem, SegmentDescriptorPresent, SegmentDescriptorAVL, SegmentDescriptorLong,
		SegmentDescriptorDB, SegmentDescriptorG)

	var c CPU
	var e kernelEntry
	var t TaskState64
	var cp BluepillCommPage
	p("cpu %d %d %d %d", unsafe.Offsetof(c.registers), unsafe.Offsetof(c.floatingPointState), unsafe.Offsetof(c.CPUArchState), unsafe.Offsetof(c.hooks))
	p("arch %d %d %d %d %d %d %d %d %d %d", unsafe.Offsetof(c.errorCode), unsafe.Offsetof(c.errorType), unsafe.Offsetof(c.vector),
		unsafe.Offsetof(c.faultAddr), unsafe.Offsetof(c.kernelEntry), unsafe.Offsetof(c.appGsBase), unsafe.Offsetof(c.hasXSAVE),
		unsafe.Offsetof(c.hasXSAVEOPT), unsafe.Offsetof(c.hasFSGSBASE), unsafe.Offsetof(c.xcr0Eax))
	p("entry %d %d %d %d %d %d %d %d %d %d", unsafe.Sizeof(e), unsafe.Offsetof(e.scratch0), unsafe.Offsetof(e.stackTop),
		unsafe.Offsetof(e.cpuSelf), unsafe.Offsetof(e.kernelCR3), unsafe.Offsetof(e.enableVMCALL), unsafe.Offsetof(e.gdt),
		unsafe.Offsetof(e.tss), unsafe.Offsetof(e.nmiStack), unsafe.Offsetof(e.debugStack))
	p("tss %d %d %d %d %d %d %d %d %d %d %d %d", unsafe.Sizeof(t), unsafe.Offsetof(t.rsp0Lo), unsafe.Offsetof(t.rsp1Lo),
		unsafe.Offsetof(t.rsp2Lo), unsafe.Offsetof(t.ist1Lo), unsafe.Offsetof(t.ist2Lo), unsafe.Offsetof(t.ist3Lo),
		unsafe.Offsetof(t.ist4Lo), unsafe.Offsetof(t.ist5Lo), unsafe.Offsetof(t.ist6Lo), unsafe.Offsetof(t.ist7Lo), unsafe.Offsetof(t.ioPerm))
	p("idt %d", unsafe.Sizeof(idt64{}))
	p("comm %d %d %d %d %d %d %d %d %d %d %d %d", unsafe.Sizeof(cp), unsafe.Offsetof(cp.SP), unsafe.Offsetof(cp.PC),
		unsafe.Offsetof(cp.PstateOrRflags), unsafe.Offsetof(cp.TLS), unsafe.Offsetof(cp.FaultAddr), unsafe.Offsetof(cp.FaultCode),
		unsafe.Offsetof(cp.Vector), unsafe.Offsetof(cp.ExitReason), unsafe.Offsetof(cp.PendingInterrupt), unsafe.Offsetof(cp.TLSUpdated),
		BluepillExitException)
	for _, d := range []SegmentDescriptor{KernelCodeSegment, KernelDataSegment, UserCodeSegment32, UserDataSegment, UserCodeSegment64} {
		p("gdesc %d %d", d.bits[0], d.bits[1])
	}

	r := rand.New(rand.NewPCG(1400, 3))
	pick32 := func() uint32 {
		switch r.IntN(4) {
		case 0:
			return uint32(r.IntN(0x1000))
		case 1:
			return uint32(r.IntN(0x100000))
		case 2:
			return []uint32{0, 0xfff, 0x1000, 0xfffff, 0x100000, 0xffffffff}[r.IntN(6)]
		}
		return r.Uint32()
	}
	for i := 0; i < 300; i++ {
		var d SegmentDescriptor
		kind := r.IntN(6)
		base, limit, dpl := pick32(), pick32(), r.IntN(4)
		flags := SegmentDescriptorFlags(r.Uint32() & 0x00F09F00)
		switch kind {
		case 0:
			d.set(base, limit, dpl, flags)
		case 1:
			d.setCode32(base, limit, dpl)
		case 2:
			d.setCode64(base, limit, dpl)
		case 3:
			d.setData(base, limit, dpl)
		case 4:
			d.setHi(base)
		default:
			d.set(base, limit, dpl, flags)
			d.setNull()
		}
		p("desc %d %d %d %d %d => %d %d %d %d %d %d", kind, base, limit, dpl, flags, d.bits[0], d.bits[1], d.Base(), d.Limit(), d.Flags(), d.DPL())
	}
	for i := 0; i < 100; i++ {
		var g Gate64
		cs, rip, dpl, ist, trap := Selector(r.Uint32()), r.Uint64(), r.IntN(4), r.IntN(10), r.IntN(2) == 0
		if trap {
			g.setTrap(cs, rip, dpl, ist)
		} else {
			g.setInterrupt(cs, rip, dpl, ist)
		}
		p("gate %d %d %d %d %t => %d %d %d %d", cs, rip, dpl, ist, trap, g.bits[0], g.bits[1], g.bits[2], g.bits[3])
	}
	for i := 0; i < 60; i++ {
		v := r.Uint64()
		if i%3 == 0 {
			v = []uint64{0, 0x00007fffffffffff, 0x0000800000000000, 0xffff7fffffffffff, 0xffff800000000000, ^uint64(0)}[r.IntN(6)]
		}
		p("canon %d => %t %t", v, IsCanonical(v), IsKernelFlags(v))
	}

	for i := 0; i < 40; i++ {
		vbits := []uint32{39, 48, 52, 57}[r.IntN(4)]
		pbits := []uint32{36, 39, 46, 52}[r.IntN(4)]
		mask := r.IntN(1 << len(ring0Features))
		pre := uintptr(0)
		if r.IntN(4) == 0 {
			pre = 44
		}
		PhysicalAddressBits = pre
		Init(ring0FS(vbits, pbits, mask))
		globals(fmt.Sprintf("init %d %d %d %d =>", vbits, pbits, mask, pre))
		if i%3 == 0 {
			DisableLA57()
			globals("nola57 =>")
		}
	}

	// Kernel and CPU setup with every feature and 48-bit addresses.
	PhysicalAddressBits = 0
	Init(ring0FS(48, 46, 1<<len(ring0Features)-1))
	var k Kernel
	k.Init(3)
	for v := 0; v < _NR_INTERRUPTS; v++ {
		if g := k.globalIDT[v]; g != (Gate64{}) {
			p("idtgate %d %d %d %d %d", v, g.bits[0], g.bits[1], g.bits[2], g.bits[3])
		}
	}
	for id := 0; id < 3; id++ {
		var c CPU
		c.Init(&k, id, nil)
		ent := kernelAddr(c.kernelEntry)
		for i := 0; i < segLast; i++ {
			if i == segTss || i == segTssHi {
				continue
			}
			p("gdt %d %d %d %d", id, i, c.gdt[i].bits[0], c.gdt[i].bits[1])
		}
		tssBase, tssLimit, desc := c.TSS()
		gdtBase, gdtLimit := c.GDT()
		idtBase, idtLimit := c.IDT()
		p("tssdesc %d %d %d %d %t %t %d %d %t %d", id, desc.Limit(), desc.Flags(), desc.DPL(), desc.Base() == uint32(tssBase),
			c.gdt[segTssHi].bits[0] == uint32(tssBase>>32), c.gdt[segTssHi].bits[1], tssLimit, desc == &c.gdt[segTss],
			tssBase-uint64(ent))
		p("tables %d %d %d %d %d %t", id, gdtBase-uint64(ent), gdtLimit, idtLimit, c.StackTop()-uint64(ent),
			idtBase == uint64(kernelAddr(&k.globalIDT[0])))
		rsp0 := uint64(c.tss.rsp0Lo) | uint64(c.tss.rsp0Hi)<<32
		ist1 := uint64(c.tss.ist1Lo) | uint64(c.tss.ist1Hi)<<32
		ist2 := uint64(c.tss.ist2Lo) | uint64(c.tss.ist2Hi)<<32
		ist3 := uint64(c.tss.ist3Lo) | uint64(c.tss.ist3Hi)<<32
		slot2 := *(*uintptr)(unsafe.Pointer(&c.nmiStack[ist2-uint64(kernelAddr(&c.nmiStack[0]))]))
		slot3 := *(*uintptr)(unsafe.Pointer(&c.debugStack[ist3-uint64(kernelAddr(&c.debugStack[0]))]))
		p("stacks %d %d %d %d %d %d %t %t %d", id, c.stackTop-uint64(ent), rsp0-uint64(ent), ist1-uint64(ent),
			ist2-uint64(ent), ist3-uint64(ent), slot2 == ent, slot3 == ent, c.tss.ioPerm)
		p("regs %d %d %d %d %d %d %d %d %t %t %t %d %t", id, c.registers.Cs, c.registers.Ds, c.registers.Es, c.registers.Ss,
			c.registers.Fs, c.registers.Gs, c.registers.Eflags, c.hasXSAVE, c.hasXSAVEOPT, c.hasFSGSBASE, c.xcr0Eax,
			c.kernelEntry == &k.cpuEntries[id])
		c.ClearErrorCode()
		code, user := c.ErrorCode()
		c.EnableVMCALL()
		on := c.enableVMCALL
		c.DisableVMCALL()
		p("cpustate %d %d %t %d %d %d %d", id, code, user, c.Vector(), c.FaultAddr(), on, c.enableVMCALL)
	}
	p("prefault %d", func() uint32 { var c CPU; c.Init(&k, 0, nil); return c.PrefaultIDT() }())

	page := make([]byte, 4096)
	cpage := OverlayBluepillCommPage(page)
	p("overlay %t %t", OverlayBluepillCommPage(page[:100]) == nil, cpage != nil)
	cpage.SetPendingInterrupt()
	off := unsafe.Offsetof(cpage.PendingInterrupt)
	before := page[off]
	first := cpage.ConsumePendingInterrupt()
	second := cpage.ConsumePendingInterrupt()
	p("pending %d %t %t %d", before, first, second, page[off])
}
