//go:build ignore

// The scripted host of the slimvm golden (see oracle/golden_slimvm.go).
// Every system call the package makes reaches emHost, which prints one line
// per call (indented by two spaces) and answers from the scenario's script.
// Addresses print through emSym: registered host allocations print as
// name+offset, kernel addresses as K|name+offset, guest physical addresses of
// registered allocations as P:name+offset, and everything else in hex.

package main

import (
	"fmt"
	"reflect"
	"syscall"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/ring0"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
	"z.gfire.dev/gvx/pkg/sentry/arch"
)

// throw replaces the runtime.throw linkname: scenarios catch it.
type emThrow string

func throw(s string) { panic(emThrow(s)) }

// emExit is the panic value of exit_group.
type emExit int

func entersyscall() {}
func exitsyscall()  {}

func addrOfSighandler() uintptr { return 0 }

func sighandler() {}

// bluepill replaces the guest entry: the scripted host only records it.
func bluepill(c *vCPU) { emHost.pf("bluepill c%d", c.id) }

type emRange struct {
	name       string
	base, size uint64
}

var emRanges []emRange

func emReg(name string, base, size uint64) {
	emRanges = append(emRanges, emRange{name, base, size})
}

func emUnreg(name string) {
	for i, r := range emRanges {
		if r.name == name {
			emRanges = append(emRanges[:i], emRanges[i+1:]...)
			return
		}
	}
}

func emName(v uint64) (string, bool) {
	for _, r := range emRanges {
		if v >= r.base && v-r.base < r.size {
			if v == r.base {
				return r.name, true
			}
			return fmt.Sprintf("%s+%#x", r.name, v-r.base), true
		}
	}
	return "", false
}

// emSym names a host or kernel virtual address.
func emSym(v uint64) string {
	if s, ok := emName(v); ok {
		return s
	}
	if k := uint64(ring0.KernelStartAddress); k != 0 && v >= k {
		if s, ok := emName(v - k); ok {
			return "K|" + s
		}
	}
	return fmt.Sprintf("%#x", v)
}

// emPhys names a guest physical address.
func emPhys(p uint64) string {
	for _, pr := range physicalRegions {
		if p >= uint64(pr.physical) && p-uint64(pr.physical) < uint64(pr.length) {
			if s, ok := emName(uint64(pr.virtual) + (p - uint64(pr.physical))); ok {
				return "P:" + s
			}
			break
		}
	}
	for _, t := range emTables {
		if uint64(t.pt.CR3(false, 0)) == p {
			return "P:root(" + t.name + ")"
		}
	}
	return fmt.Sprintf("%#x", p)
}

type emTable struct {
	name string
	pt   *pagetables.PageTables
}

var emTables []emTable

type emRun struct {
	errno  unix.Errno
	status int64
}

type emVec struct {
	vector ring0.Vector
	cr2    uint64
	code   uintptr
	user   bool
}

type emHostT struct {
	silent   bool
	pid      int
	tid      uint64
	procs    int
	feats    cpuid.FeatureSet
	mmaps    []uintptr
	errs     map[string][]unix.Errno
	vecs     []emVec
	cr2      uint64
	code     uintptr
	user     bool
	runs     []emRun
	now      []int64
	waitHook func()
	killHook func()
	runHook  func()
	waitErrs []unix.Errno
	tgkill   []unix.Errno
	nextID   uintptr
}

var emHost = &emHostT{pid: 4242, nextID: 300}

func (h *emHostT) pf(format string, a ...any) {
	if h.silent {
		return
	}
	p("  "+format, a...)
}

func (h *emHostT) err(name string) unix.Errno {
	if q := h.errs[name]; len(q) > 0 {
		h.errs[name] = q[1:]
		return q[0]
	}
	return 0
}

func (h *emHostT) fsBase() uint64 { return 0x7f0000000000 + h.tid<<12 }

func (h *emHostT) Getpid() int { return h.pid }

func (h *emHostT) Tid() uint64 { return h.tid }

func (h *emHostT) Gomaxprocs() int { return h.procs }

func (h *emHostT) FeatureSet() cpuid.FeatureSet { return h.feats }

func (h *emHostT) AddrOfStart() uintptr { return 0xffff800000123000 }

func (h *emHostT) ReadCR2() uintptr {
	h.pf("readCR2 -> %#x", h.cr2)
	return uintptr(h.cr2)
}

func (h *emHostT) ErrorCode(c *vCPU) (uintptr, bool) { return h.code, h.user }

func (h *emHostT) SetCPUIDFaulting(on bool) bool {
	h.pf("cpuid faulting %t", on)
	return true
}

func (h *emHostT) Halt(regs *arch.Registers) {
	h.pf("halt rip=%#x rax=%#x", regs.Rip, regs.Rax)
}

func (h *emHostT) ReplaceSignalHandler(sig syscall.Signal) error {
	h.pf("replace signal handler %d", int(sig))
	return nil
}

func (h *emHostT) SwitchToUser(c *vCPU, o ring0.SwitchOpts) ring0.Vector {
	v := h.vecs[0]
	h.vecs = h.vecs[1:]
	h.cr2, h.code, h.user = v.cr2, v.code, v.user
	h.pf("switch c%d upcid=%d kpcid=%d flush=%t full=%t -> %#x", c.id, o.UserPCID, o.KernelPCID, o.Flush, o.FullRestore, uint32(v.vector))
	return v.vector
}

func (h *emHostT) Tgkill(pid, tid int, sig syscall.Signal) error {
	e := syscall.Errno(0)
	if len(h.tgkill) > 0 {
		e = h.tgkill[0]
		h.tgkill = h.tgkill[1:]
	}
	h.pf("tgkill %d %d %d -> %d", pid, tid, int(sig), int(e))
	if h.killHook != nil {
		h.killHook()
	}
	if e != 0 {
		return e
	}
	return nil
}

func (h *emHostT) Syscall6(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, syscall.Errno) {
	r, e := h.sys(trap, a1, a2, a3, a4, a5, a6)
	return r, 0, e
}

func (h *emHostT) RawSyscall(trap, a1, a2, a3 uintptr) (uintptr, unix.Errno) {
	return h.sys(trap, a1, a2, a3, 0, 0, 0)
}

func (h *emHostT) RawSyscall6(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, unix.Errno) {
	return h.sys(trap, a1, a2, a3, a4, a5, a6)
}

func (h *emHostT) RawSyscallErrno(trap, a1, a2, a3 uintptr) unix.Errno {
	_, e := h.sys(trap, a1, a2, a3, 0, 0, 0)
	return e
}

func (h *emHostT) RawSyscallErrno6(trap, a1, a2, a3, a4, a5, a6 uintptr) unix.Errno {
	_, e := h.sys(trap, a1, a2, a3, a4, a5, a6)
	return e
}

func (h *emHostT) sys(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, unix.Errno) {
	switch trap {
	case unix.SYS_IOCTL:
		return h.ioctl(a1, a2, a3)
	case unix.SYS_MMAP:
		if len(h.mmaps) == 0 {
			panic("emHost: no scripted mmap answer")
		}
		r := h.mmaps[0]
		h.mmaps = h.mmaps[1:]
		if r < 4096 {
			h.pf("mmap %#x %#x %d %#x %d %d -> %d", a1, a2, a3, a4, int(int32(a5)), a6, r)
			return 0, unix.Errno(r)
		}
		h.pf("mmap %#x %#x %d %#x %d %d -> %#x", a1, a2, a3, a4, int(int32(a5)), a6, r)
		return r, 0
	case unix.SYS_FUTEX:
		if a2&^linux.FUTEX_PRIVATE_FLAG == linux.FUTEX_WAKE {
			h.pf("futex wake %s", emSym(uint64(a1)))
			return 0, 0
		}
		e := unix.Errno(0)
		if len(h.waitErrs) > 0 {
			e = h.waitErrs[0]
			h.waitErrs = h.waitErrs[1:]
		}
		h.pf("futex wait %s %d %d -> %d", emSym(uint64(a1)), a3, *(*int64)(unsafe.Pointer(a4)), int(e))
		if h.waitHook != nil {
			h.waitHook()
		}
		return 0, e
	case unix.SYS_ARCH_PRCTL:
		v := h.fsBase()
		name := "fs"
		if a1 == linux.ARCH_GET_GS {
			v += 0x800
			name = "gs"
		}
		*(*uint64)(unsafe.Pointer(a2)) = v
		h.pf("arch_prctl get_%s -> %#x", name, v)
		return 0, 0
	case unix.SYS_MADVISE:
		e := h.err("madvise")
		h.pf("madvise %s %#x %d -> %d", emSym(uint64(a1)), a2, a3, int(e))
		return 0, e
	case unix.SYS_GETTIMEOFDAY:
		e := h.err("gettimeofday")
		var now int64
		if len(h.now) > 0 {
			now = h.now[0]
			h.now = h.now[1:]
		}
		if e == 0 {
			(*unix.Timeval)(unsafe.Pointer(a1)).Sec = now
		}
		h.pf("gettimeofday -> %d %d", now, int(e))
		return 0, e
	case unix.SYS_WRITE:
		b := unsafe.Slice((*byte)(unsafe.Pointer(a2)), a3)
		h.pf("write %d %q", a1, string(b))
		return a3, 0
	case unix.SYS_EXIT_GROUP:
		h.pf("exit_group %d", a1)
		panic(emExit(a1))
	}
	panic(fmt.Sprintf("emHost: unexpected system call %d", trap))
}

func emSeg(s *segment) string {
	return fmt.Sprintf("%s/%#x/%#x/%d/%d/%d/%d/%d/%d/%d/%d/%d", emSym(s.base), s.limit, s.selector, s.typ, s.present, s.DPL, s.DB, s.S, s.L, s.G, s.AVL, s.unusable)
}

// emCPUName names RAX of the boot registers: a vCPU pointer.
// The vCPU starts with ring0.CPU, so its address is that of the CPU; cfg
// lives inside the vCPU.
func emCPUName(v uint64, cfg *slimvmConfig) string {
	c := uintptr(unsafe.Pointer(cfg)) - unsafe.Offsetof(vCPU{}.vmxConfig)
	if v == uint64(c) {
		return "self"
	}
	return emSym(v)
}

func (h *emHostT) ioctl(fd, req, arg uintptr) (uintptr, unix.Errno) {
	switch req {
	case _SLIMVM_SET_TSS_ADDR:
		e := h.err("SET_TSS_ADDR")
		h.pf("ioctl fd SET_TSS_ADDR %#x -> %d", arg, int(e))
		return 0, e
	case _SLIMVM_CREATE_VCPU:
		cfg := (*slimvmConfig)(unsafe.Pointer(arg))
		u, s := &cfg.userRegs, &cfg.sysRegs
		e := h.err("CREATE_VCPU")
		var r uintptr
		if e == 0 {
			r = h.nextID
			h.nextID++
		}
		h.pf("ioctl fd CREATE_VCPU sandbox=%#x vcpu=%d -> %d %d", cfg.sandboxID, cfg.vcpu, r, int(e))
		h.pf("  regs rax=%s rsp=%s rip=%#x rflags=%#x other=%#x", emCPUName(u.RAX, cfg), emSym(u.RSP), u.RIP, u.RFLAGS,
			u.RBX|u.RCX|u.RDX|u.RSI|u.RDI|u.RBP|u.R8|u.R9|u.R10|u.R11|u.R12|u.R13|u.R14|u.R15)
		h.pf("  sregs cs=%s ds=%s es=%s fs=%s gs=%s ss=%s", emSeg(&s.CS), emSeg(&s.DS), emSeg(&s.ES), emSeg(&s.FS), emSeg(&s.GS), emSeg(&s.SS))
		h.pf("  sregs tr=%s ldt=%s gdt=%s/%#x idt=%s/%#x", emSeg(&s.TR), emSeg(&s.LDT), emSym(s.GDT.base), s.GDT.limit, emSym(s.IDT.base), s.IDT.limit)
		h.pf("  sregs cr0=%#x cr2=%#x cr3=%s cr4=%#x cr8=%#x efer=%#x apic=%#x bitmap=%#x", s.CR0, s.CR2, emPhys(s.CR3), s.CR4, s.CR8, s.EFER, s.apicBase, s.interruptBitmap)
		h.pf("  status=%d pf=%#x regions=%d", cfg.status, cfg.pagefaultPhysical, cfg.memoryRegionNum)
		rs := unsafe.Slice((*userMemoryRegion)(unsafe.Pointer(cfg.memoryRegionAddr)), cfg.memoryRegionNum)
		for _, mr := range rs {
			h.pf("  region gpa=%#x size=%#x uaddr=%#x", mr.guestPhysAddr, mr.memorySize, mr.userspaceAddr)
		}
		return r, e
	case _SLIMVM_RUN:
		cfg := (*slimvmConfig)(unsafe.Pointer(arg))
		s := h.runs[0]
		h.runs = h.runs[1:]
		cfg.status = s.status
		if h.runHook != nil {
			h.runHook()
		}
		h.pf("ioctl fd RUN vcpu=%d sandbox=%#x -> %d status=%#x", cfg.vcpu, cfg.sandboxID, int(s.errno), s.status)
		return 0, s.errno
	case _SLIMVM_NMI:
		e := h.err("NMI")
		h.pf("ioctl fd NMI vcpu=%d -> %d", *(*uint64)(unsafe.Pointer(arg)), int(e))
		return 0, e
	}
	panic(fmt.Sprintf("emHost: unexpected ioctl %#x", req))
}

// emKernelRanges registers the kernel entries and the IDT of k; machine.go
// calls it after Kernel.Init through a shadow rewrite.
func emKernelRanges(k *ring0.Kernel) {
	emUnreg("entries")
	emUnreg("idt")
	v := reflect.ValueOf(k).Elem()
	ents := v.FieldByName("cpuEntries")
	size := ents.Type().Elem().Size()
	emReg("entries", uint64(ents.Pointer()), uint64(size)*uint64(ents.Len()))
	emReg("idt", uint64(v.FieldByName("globalIDT").Pointer()), 4096)
}
