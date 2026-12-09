//go:build ignore

// The scripted host of the kvm golden (see oracle/golden_kvm.go). Every
// system call the package makes reaches emHost, which prints one line per
// call (indented by two spaces) and answers from the scenario's script.
// Addresses print through emSym: registered host allocations print as
// name+offset, kernel addresses as K|name+offset, guest physical addresses of
// registered allocations as P:name+offset, and everything else in hex.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/ring0"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
)

// throw replaces the runtime.throw linkname: scenarios catch it.
type emThrow string

func throw(s string) { panic(emThrow(s)) }

// emExit is the panic value of exit_group.
type emExit int

func entersyscall() {}
func exitsyscall()  {}

func addrOfSigsysHandler() uintptr { return 0 }

func rdfsbase() uint64 { return emHost.fsBase() }
func rdgsbase() uint64 { return emHost.fsBase() + 0x800 }

func getcs() uint16 { return emHost.cs }

func rdDR6() uint64 {
	emHost.pf("rdDR6 -> %#x", emHost.dr6)
	return emHost.dr6
}

func wrDR6(v uint64) { emHost.pf("wrDR6 %#x", v) }

// bluepill replaces the guest entry: the scripted host only records it.
func bluepill(c *vCPU) { emHost.pf("bluepill c%d", c.id) }

// seccompMmapRules keeps the machine pool bookkeeping of the original; the
// filter install runs in its once, which NewDeferredMmap consumes.
func seccompMmapRules(m *machine) {
	seccompMmapRulesOnce.Do(func() { emHost.pf("install mmap trap") })
	machinePoolMu.Lock()
	n := machinePoolLen.Load()
	i := uint32(0)
	for ; i < n; i++ {
		if machinePool[i].Load() == nil {
			break
		}
	}
	if i == n {
		if i == machinePoolSize {
			machinePoolMu.Unlock()
			panic("machinePool is full")
		}
		machinePoolLen.Add(1)
	}
	machinePool[i].Store(m)
	m.machinePoolIndex = i
	machinePoolMu.Unlock()
	emHost.pf("machinePool %d", i)
}

type emRange struct {
	name       string
	base, size uint64
}

var (
	emRanges []emRange
	emFds    = map[int]string{}
)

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

func emFd(fd int) string {
	if s, ok := emFds[fd]; ok {
		return s
	}
	return fmt.Sprintf("fd%d", fd)
}

func emSha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

type emRun struct {
	errno  unix.Errno
	exit   uint32
	data   [4]uint64
	ready  uint8
	ifFlag uint8
	// The rt_sigtimedwait answer after an EINTR.
	sig    uintptr
	sigErr unix.Errno
}

type emVec struct {
	vector ring0.Vector
	cr2    uint64
	code   uintptr
	user   bool
	dr6    uint64
}

type emHostT struct {
	quiet    bool
	silent   bool
	calls    map[string]int
	pid      int
	tid      uint64
	cs       uint16
	tscs     []uint64
	tsc      uint64
	tscStep  uint64
	procs    int
	feats    cpuid.FeatureSet
	maps     string
	fdMaps   string
	mapsPos  int
	mmaps    []uintptr
	errs     map[string][]unix.Errno
	ext      map[uintptr]uintptr
	cpuid    []cpuidEntry
	runSize  uintptr
	tscKhz   uintptr
	vecs     []emVec
	cr2      uint64
	code     uintptr
	user     bool
	dr6      uint64
	runs     []emRun
	lastRun  emRun
	regs     userRegs
	shadow   uint8
	waitHook func()
	tgkill   []unix.Errno
	vmFd     int
	runMem   map[int][]byte
}

var emHost = &emHostT{pid: 4242, cs: 3, runSize: 0x3000, vmFd: 100, calls: map[string]int{}, runMem: map[int][]byte{}}

func (h *emHostT) pf(format string, a ...any) {
	if h.silent {
		return
	}
	if h.quiet {
		f := strings.Fields(fmt.Sprintf(format, a...))
		h.calls[strings.Join(f[:min(3, len(f))], " ")]++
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

func (h *emHostT) Rdtsc() int64 {
	if len(h.tscs) > 0 {
		v := h.tscs[0]
		h.tscs = h.tscs[1:]
		return int64(v)
	}
	v := h.tsc
	h.tsc += h.tscStep
	return int64(v)
}

func (h *emHostT) ReadCR2() uintptr {
	h.pf("readCR2 -> %#x", h.cr2)
	return uintptr(h.cr2)
}

func (h *emHostT) ErrorCode(c *vCPU) (uintptr, bool) { return h.code, h.user }

func (h *emHostT) ReplaceSigsys() error {
	h.pf("replace SIGSYS handler")
	return nil
}

func (h *emHostT) SwitchToUser(c *vCPU, o ring0.SwitchOpts) ring0.Vector {
	v := h.vecs[0]
	h.vecs = h.vecs[1:]
	h.cr2, h.code, h.user, h.dr6 = v.cr2, v.code, v.user, v.dr6
	h.pf("switch c%d upcid=%d kpcid=%d flush=%t full=%t -> %#x", c.id, o.UserPCID, o.KernelPCID, o.Flush, o.FullRestore, uint32(v.vector))
	return v.vector
}

type emMapsFile struct{ r io.Reader }

func (m *emMapsFile) Read(b []byte) (int, error) { return m.r.Read(b) }
func (m *emMapsFile) Close() error               { return nil }

func (h *emHostT) OpenMaps() (*emMapsFile, error) {
	return &emMapsFile{r: bytes.NewReader([]byte(h.maps))}, nil
}

func (h *emHostT) Seek(fd int, off int64, whence int) (int64, error) {
	h.pf("seek %s %d %d", emFd(fd), off, whence)
	h.mapsPos = int(off)
	return off, nil
}

func (h *emHostT) Read(fd int, b []byte) (int, error) {
	n := copy(b, h.fdMaps[h.mapsPos:])
	h.mapsPos += n
	h.pf("read %s %d -> %d", emFd(fd), len(b), n)
	return n, nil
}

func (h *emHostT) Close(fd int) error {
	h.pf("close %s", emFd(fd))
	return nil
}

func (h *emHostT) Tgkill(pid, tid int, sig unix.Signal) error {
	e := unix.Errno(0)
	if len(h.tgkill) > 0 {
		e = h.tgkill[0]
		h.tgkill = h.tgkill[1:]
	}
	h.pf("tgkill %d %d %d -> %d", pid, tid, int(sig), int(e))
	if e != 0 {
		return e
	}
	return nil
}

func (h *emHostT) Syscall(trap, a1, a2, a3 uintptr) (uintptr, uintptr, unix.Errno) {
	r, e := h.sys(trap, a1, a2, a3, 0, 0, 0)
	return r, 0, e
}

func (h *emHostT) Syscall6(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, unix.Errno) {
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

func emU64(addr uintptr) uint64 { return *(*uint64)(unsafe.Pointer(addr)) }

func (h *emHostT) sys(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, unix.Errno) {
	switch trap {
	case unix.SYS_IOCTL:
		return h.ioctl(int(a1), a2, a3)
	case unix.SYS_MMAP:
		return h.mmap(a1, a2, a3, a4, int(int32(a5)), a6)
	case unix.SYS_MUNMAP:
		h.pf("munmap %s %#x", emSym(uint64(a1)), a2)
		return 0, 0
	case unix.SYS_MPROTECT:
		h.pf("mprotect %s %#x %d", emSym(uint64(a1)), a2, a3)
		return 0, 0
	case unix.SYS_FUTEX:
		if a2&^linux.FUTEX_PRIVATE_FLAG == linux.FUTEX_WAKE {
			h.pf("futex wake %s", emSym(uint64(a1)))
			return 0, 0
		}
		h.pf("futex wait %s %d", emSym(uint64(a1)), a3)
		if h.waitHook != nil {
			h.waitHook()
		}
		return 0, 0
	case unix.SYS_SIGALTSTACK:
		h.pf("sigaltstack %s", emSym(uint64(a2)))
		return 0, 0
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
	case unix.SYS_RT_SIGPROCMASK:
		h.pf("sigprocmask %d %#x", a1, emU64(a2))
		return 0, 0
	case unix.SYS_SCHED_YIELD:
		h.pf("sched_yield")
		return 0, 0
	case unix.SYS_RT_SIGTIMEDWAIT:
		r := h.lastRun
		h.pf("sigtimedwait %#x -> %d %d", emU64(a1), r.sig, int(r.sigErr))
		return r.sig, r.sigErr
	case unix.SYS_WRITE:
		// printExitReason passes the address of a slice header, not of its
		// bytes; print the title it means, as the port writes it.
		for i := range printHexTitles {
			if a2 == uintptr(unsafe.Pointer(&printHexTitles[i])) {
				h.pf("write %d %q", a1, string(printHexTitles[i]))
				return a3, 0
			}
		}
		b := unsafe.Slice((*byte)(unsafe.Pointer(a2)), a3)
		h.pf("write %d %q", a1, string(b))
		return a3, 0
	case unix.SYS_EXIT_GROUP:
		h.pf("exit_group %d", a1)
		panic(emExit(a1))
	}
	panic(fmt.Sprintf("emHost: unexpected system call %d", trap))
}

func (h *emHostT) mmap(addr, length, prot, flags uintptr, fd int, off uintptr) (uintptr, unix.Errno) {
	if name, ok := emFds[fd]; ok && len(name) > 4 && name[:4] == "vcpu" {
		e := h.err("mmap")
		if e != 0 {
			h.pf("mmap %#x %#x %d %#x %s %d -> %d", addr, length, prot, flags, name, off, int(e))
			return 0, e
		}
		buf := make([]byte, length+0x1000)
		a := uintptr(unsafe.Pointer(&buf[0]))
		a = (a + 0xfff) &^ 0xfff
		mem := unsafe.Slice((*byte)(unsafe.Pointer(a)), length)
		h.runMem[fd] = buf
		emReg("run"+name[4:], uint64(a), uint64(length))
		h.pf("mmap %#x %#x %d %#x %s %d -> %s", addr, length, prot, flags, name, off, emSym(uint64(a)))
		_ = mem
		return a, 0
	}
	if len(h.mmaps) == 0 {
		panic("emHost: no scripted mmap answer")
	}
	r := h.mmaps[0]
	h.mmaps = h.mmaps[1:]
	if r < 4096 {
		h.pf("mmap %#x %#x %d %#x %d %d -> %d", addr, length, prot, flags, fd, off, r)
		return 0, unix.Errno(r)
	}
	h.pf("mmap %#x %#x %d %#x %d %d -> %#x", addr, length, prot, flags, fd, off, r)
	return r, 0
}

var emReqNames = map[uintptr]string{
	KVM_CREATE_VM: "CREATE_VM", KVM_GET_VCPU_MMAP_SIZE: "GET_VCPU_MMAP_SIZE", KVM_CREATE_VCPU: "CREATE_VCPU",
	KVM_SET_TSS_ADDR: "SET_TSS_ADDR", KVM_RUN: "RUN", KVM_NMI: "NMI", KVM_CHECK_EXTENSION: "CHECK_EXTENSION",
	KVM_GET_TSC_KHZ: "GET_TSC_KHZ", KVM_SET_TSC_KHZ: "SET_TSC_KHZ", KVM_INTERRUPT: "INTERRUPT",
	KVM_SET_MSRS: "SET_MSRS", KVM_SET_USER_MEMORY_REGION: "SET_USER_MEMORY_REGION", KVM_IOEVENTFD: "IOEVENTFD",
	KVM_SET_REGS: "SET_REGS", KVM_SET_SREGS: "SET_SREGS", KVM_GET_REGS: "GET_REGS", KVM_GET_SREGS: "GET_SREGS",
	KVM_GET_SUPPORTED_CPUID: "GET_SUPPORTED_CPUID", KVM_SET_CPUID2: "SET_CPUID2", KVM_SET_SIGNAL_MASK: "SET_SIGNAL_MASK",
	KVM_GET_VCPU_EVENTS: "GET_VCPU_EVENTS", KVM_SET_VCPU_EVENTS: "SET_VCPU_EVENTS", KVM_SET_DEVICE_ATTR: "SET_DEVICE_ATTR",
}

// emSlotDefer makes slot lines of a deferred machine name the block that
// holds the scenario file: its on-demand slot is the fault block around a
// host allocation, whose address differs per run.
var emSlotDefer bool

func emSlot(gpa, size, uaddr uint64) string {
	if emSlotDefer {
		for _, r := range emRanges {
			if r.name == "file" && r.base >= uaddr && r.base-uaddr < size {
				return "blk:file"
			}
		}
	}
	return fmt.Sprintf("gpa=%#x size=%#x uaddr=%#x", gpa, size, uaddr)
}

func emSeg(s *segment) string {
	return fmt.Sprintf("%s/%#x/%#x/%d/%d/%d/%d/%d/%d/%d/%d/%d", emSym(s.base), s.limit, s.selector, s.typ, s.present, s.DPL, s.DB, s.S, s.L, s.G, s.AVL, s.unusable)
}

// emCPUName names RAX of the boot registers: a vCPU pointer.
func emRegVal(fd int, v uint64) string {
	if name, ok := emFds[fd]; ok && v != 0 {
		c := (*vCPU)(unsafe.Pointer(uintptr(v)))
		if emFds[c.fd] == name && name[:4] == "vcpu" {
			return "cpu" + name[4:]
		}
	}
	return emSym(v)
}

func (h *emHostT) ioctl(fd int, req, arg uintptr) (uintptr, unix.Errno) {
	name := emReqNames[req]
	f := emFd(fd)
	e := h.err(name)
	var r uintptr
	detail := ""
	switch req {
	case KVM_CREATE_VM:
		if e == 0 {
			r = uintptr(h.vmFd)
			emFds[h.vmFd] = "vm"
		}
	case KVM_GET_VCPU_MMAP_SIZE:
		r = h.runSize
	case KVM_CHECK_EXTENSION:
		detail = fmt.Sprintf(" %#x", arg)
		if v, ok := h.ext[arg]; ok && e == 0 {
			r = v
		} else if e == 0 {
			e = unix.EINVAL
		}
	case KVM_GET_SUPPORTED_CPUID:
		t := (*cpuidEntries)(unsafe.Pointer(arg))
		detail = fmt.Sprintf(" nr=%d", t.nr)
		if e == 0 {
			t.nr = uint32(len(h.cpuid))
			copy(t.entries[:], h.cpuid)
		}
	case KVM_CREATE_VCPU:
		detail = fmt.Sprintf(" %d", arg)
		if e == 0 {
			r = 200 + arg
			emFds[int(r)] = fmt.Sprintf("vcpu%d", arg)
		}
	case KVM_SET_TSS_ADDR, KVM_SET_TSC_KHZ:
		detail = fmt.Sprintf(" %#x", arg)
	case KVM_GET_TSC_KHZ:
		if e == 0 {
			r = h.tscKhz
		}
	case KVM_SET_USER_MEMORY_REGION:
		u := (*userMemoryRegion)(unsafe.Pointer(arg))
		detail = fmt.Sprintf(" slot=%d flags=%d %s", u.slot, u.flags, emSlot(u.guestPhysAddr, u.memorySize, u.userspaceAddr))
	case KVM_SET_SIGNAL_MASK:
		d := unsafe.Slice((*uint32)(unsafe.Pointer(arg)), 3)
		detail = fmt.Sprintf(" len=%d %#x %#x", d[0], d[1], d[2])
	case KVM_SET_CPUID2:
		t := (*cpuidEntries)(unsafe.Pointer(arg))
		b := unsafe.Slice((*byte)(unsafe.Pointer(&t.entries[0])), int(t.nr)*int(unsafe.Sizeof(t.entries[0])))
		detail = fmt.Sprintf(" nr=%d %s", t.nr, emSha(b))
	case KVM_SET_MSRS:
		m := (*modelControlRegisters)(unsafe.Pointer(arg))
		detail = fmt.Sprintf(" n=%d", m.nmsrs)
		for i := 0; i < int(m.nmsrs); i++ {
			detail += fmt.Sprintf(" %#x=%#x", m.entries[i].index, m.entries[i].data)
		}
	case KVM_SET_SREGS:
		s := (*systemRegs)(unsafe.Pointer(arg))
		detail = fmt.Sprintf(" cs=%s ds=%s es=%s fs=%s gs=%s ss=%s tr=%s ldt=%s gdt=%s/%#x idt=%s/%#x cr0=%#x cr2=%#x cr3=%s cr4=%#x cr8=%#x efer=%#x apic=%#x",
			emSeg(&s.CS), emSeg(&s.DS), emSeg(&s.ES), emSeg(&s.FS), emSeg(&s.GS), emSeg(&s.SS), emSeg(&s.TR), emSeg(&s.LDT),
			emSym(s.GDT.base), s.GDT.limit, emSym(s.IDT.base), s.IDT.limit, s.CR0, s.CR2, emPhys(s.CR3), s.CR4, s.CR8, s.EFER, s.apicBase)
	case KVM_SET_REGS:
		u := (*userRegs)(unsafe.Pointer(arg))
		detail = fmt.Sprintf(" rax=%s rbx=%#x rcx=%#x rdx=%#x rsi=%#x rdi=%#x rsp=%s rbp=%#x r8=%#x r9=%#x r10=%#x r11=%#x r12=%#x r13=%#x r14=%#x r15=%#x rip=%#x rflags=%#x",
			emRegVal(fd, u.RAX), u.RBX, u.RCX, u.RDX, u.RSI, u.RDI, emSym(u.RSP), u.RBP, u.R8, u.R9, u.R10, u.R11, u.R12, u.R13, u.R14, u.R15, u.RIP, u.RFLAGS)
	case KVM_GET_REGS:
		if e == 0 {
			*(*userRegs)(unsafe.Pointer(arg)) = h.regs
		}
	case KVM_SET_DEVICE_ATTR:
		d := (*struct {
			flags uint32
			group uint32
			attr  uint64
			addr  uintptr
		})(unsafe.Pointer(arg))
		detail = fmt.Sprintf(" group=%d attr=%d val=%#x", d.group, d.attr, emU64(d.addr))
	case KVM_INTERRUPT:
		detail = fmt.Sprintf(" %d", *(*uint32)(unsafe.Pointer(arg)))
	case KVM_GET_VCPU_EVENTS:
		if e == 0 {
			ev := (*kvmVcpuEvents)(unsafe.Pointer(arg))
			*ev = kvmVcpuEvents{}
			ev.interrupt.shadow = h.shadow
			ev.flags = 0x10
		}
	case KVM_SET_VCPU_EVENTS:
		ev := (*kvmVcpuEvents)(unsafe.Pointer(arg))
		detail = fmt.Sprintf(" shadow=%d flags=%#x", ev.interrupt.shadow, ev.flags)
	case KVM_NMI:
	case KVM_RUN:
		run := (*runData)(unsafe.Pointer(&h.runMem[fd][0]))
		run = (*runData)(unsafe.Pointer((uintptr(unsafe.Pointer(run)) + 0xfff) &^ 0xfff))
		s := h.runs[0]
		h.runs = h.runs[1:]
		h.lastRun = s
		detail = fmt.Sprintf(" req=%d", run.requestInterruptWindow)
		e = s.errno
		run.exitReason = s.exit
		run.readyForInterruptInjection = s.ready
		run.ifFlag = s.ifFlag
		copy(run.data[:], s.data[:])
		h.pf("ioctl %s %s%s -> %d exit=%#x", f, name, detail, int(e), s.exit)
		return 0, e
	default:
		panic(fmt.Sprintf("emHost: unexpected ioctl %#x", req))
	}
	h.pf("ioctl %s %s%s -> %#x %d", f, name, detail, r, int(e))
	if e != 0 {
		return 0, e
	}
	return r, 0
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
