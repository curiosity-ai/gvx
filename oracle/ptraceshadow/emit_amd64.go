//go:build ignore

// This file is not part of the oracle build. oracle/golden_ptrace.go copies
// it next to a copy of .references/pkg/sentry/platform/ptrace, renamed to
// package main, so it reaches the unexported helpers and the engine.

package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	pkgcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/usermem"
)

func ptRegs(r *arch.Registers) string {
	v := reflect.ValueOf(r.PtraceRegs)
	var sb strings.Builder
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).Kind() != reflect.Uint64 {
			continue
		}
		if sb.Len() > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%x", v.Field(i).Uint())
	}
	return sb.String()
}

func ptRandValue(r *rand.Rand) uint64 {
	switch r.IntN(4) {
	case 0:
		return uint64(r.IntN(600))
	case 1:
		return uint64(-int64(r.IntN(600)))
	case 2:
		return r.Uint64() >> uint(r.IntN(64))
	default:
		return r.Uint64()
	}
}

func ptRandRegs(r *rand.Rand) arch.Registers {
	var regs arch.Registers
	v := reflect.ValueOf(&regs.PtraceRegs).Elem()
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).Kind() == reflect.Uint64 {
			v.Field(i).SetUint(ptRandValue(r))
		}
	}
	return regs
}

func ptErr(err error) string {
	if err == nil {
		return "0"
	}
	if e, ok := err.(unix.Errno); ok {
		return fmt.Sprintf("%d", uint64(e))
	}
	return "?" + err.Error()
}

func ptPure(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(9101, 37))
	fmt.Fprintf(w, "const %d %d %d %d %d %x\n", ERESTARTSYS, ERESTARTNOINTR, ERESTARTNOHAND, ERESTART_RESTARTBLOCK, initRegsRipAdjustment, uint32(syscallEvent))
	fmt.Fprintf(w, "misc %d %d %t %t %s\n", (*PTrace)(nil).MapUnit(), (*PTrace)(nil).ConcurrencyCount(), (*PTrace)(nil).SupportsAddressSpaceIO(), (&PTrace{}).DetectsCPUPreemption(), strings.Join(precompiledProgramNames, ","))
	for i := 0; i < 64; i++ {
		init := ptRandRegs(r)
		sysno := uintptr(r.IntN(500))
		n := r.IntN(8)
		args := make([]arch.SyscallArgument, n)
		var as []string
		for j := range args {
			args[j].Value = uintptr(ptRandValue(r))
			as = append(as, fmt.Sprintf("%x", args[j].Value))
		}
		if n == 0 {
			as = []string{"-"}
		}
		out := createSyscallRegs(&init, sysno, args...)
		fmt.Fprintf(w, "csr %s %d %s %s\n", ptRegs(&init), sysno, strings.Join(as, ","), ptRegs(&out))
	}
	for i := 0; i < 16; i++ {
		regs := ptRandRegs(r)
		in := regs
		updateSyscallRegs(&regs)
		fmt.Fprintf(w, "usr %s %s\n", ptRegs(&in), ptRegs(&regs))
	}
	for i := 0; i < 32; i++ {
		var regs arch.Registers
		regs.Rax = ptRandValue(r)
		v, err := syscallReturnValue(&regs)
		fmt.Fprintf(w, "srv %x %x %s\n", regs.Rax, v, ptErr(err))
	}
	for i := 0; i < 16; i++ {
		var regs arch.Registers
		regs.Eflags = ptRandValue(r)
		fmt.Fprintf(w, "step %x %t\n", regs.Eflags, isSingleStepping(&regs))
	}
	for i := 0; i < 4; i++ {
		regs := ptRandRegs(r)
		fmt.Fprintf(w, "dump %s %q\n", ptRegs(&regs), dumpRegs(&regs))
	}
	for i := 0; i < 24; i++ {
		regs := ptRandRegs(r)
		in := regs
		var si linux.SignalInfo
		si.Signo = int32([]linux.Signal{linux.SIGSYS, linux.SIGSEGV, linux.SIGTRAP, linux.SIGCHLD}[r.IntN(4)])
		si.Code = int32(r.IntN(5)) - 2
		si.SetAddr(ptRandValue(r))
		inSigno := si.Signo
		patchSignalInfo(&regs, &si)
		fmt.Fprintf(w, "patch %s %d %d %x %s %d %d %x\n", ptRegs(&in), inSigno, si.Code, si.Addr(), ptRegs(&regs), si.Signo, si.Code, si.Addr())
	}
	for i := 0; i < 8; i++ {
		regs := ptRandRegs(r)
		in := regs
		ppid := int32(r.Uint32())
		initChildProcessPPID(&regs, ppid)
		fmt.Fprintf(w, "ppid %s %d %s\n", ptRegs(&in), ppid, ptRegs(&regs))
	}
	for i := 0; i < 8; i++ {
		t := &thread{initRegs: ptRandRegs(r)}
		in := t.initRegs
		t.adjustInitRegsRip()
		fmt.Fprintf(w, "adj %s %s\n", ptRegs(&in), ptRegs(&t.initRegs))
	}
	for i := 0; i < 8; i++ {
		t := &thread{initRegs: ptRandRegs(r)}
		regs := ptRandRegs(r)
		in := regs
		t.resetSysemuRegs(&regs)
		fmt.Fprintf(w, "reset %s %s %s\n", ptRegs(&t.initRegs), ptRegs(&in), ptRegs(&regs))
	}
	for _, x := range []bool{false, true} {
		a := archContext{fpLen: 832 + r.IntN(4096), useXsave: x}
		fmt.Fprintf(w, "fp %t %d %x %d\n", x, a.fpLen, a.floatingPointRegSet(), a.floatingPointLength())
	}
	// Wait statuses as wait4 reports them, decoded by unix.WaitStatus.
	statuses := []uint32{0, 0x100, 0x7f00 | 0x7f, 0x137f, 0x57f, 0x857f, 0x0605857f, 0x1057f, 0x0b7f, 0x9, 0x8b, 0x80, 0xffff, 0x47f, 0x37f, 0x117f}
	for i := 0; i < 16; i++ {
		statuses = append(statuses, r.Uint32()&0xffffff)
	}
	for _, s := range statuses {
		ws := unix.WaitStatus(s)
		fmt.Fprintf(w, "ws %x %t %d %d %t %t %d %d %t\n", s, ws.Stopped(), int(ws.StopSignal()), ws.TrapCause(), ws.Exited(), ws.Signaled(), ws.ExitStatus(), int(ws.Signal()), ws.Continued())
	}
	// The seccomp information of the platform, with a pinned process id.
	info := (*PTrace)(nil).SeccompInfo()
	vars := info.Variables()
	var keys []string
	for k := range vars {
		keys = append(keys, k)
	}
	sortStrings(keys)
	fmt.Fprintf(w, "seccomp %s %s %d\n", info.ConfigKey(), strings.Join(keys, ","), len(info.HottestSyscalls()))
	pinned := vars.Copy()
	pinned.SetUint64(selfPIDVarName, 0x1234567890)
	fmt.Fprintf(w, "rules %q\n", info.SyscallFilters(pinned).String())
	// The precompiled stub programs checked into the package.
	for _, name := range precompiledProgramNames {
		p, ok := GetPrecompiled(name)
		var ws []string
		for _, x := range p.Bytecode32 {
			ws = append(ws, fmt.Sprintf("%08x", x))
		}
		fmt.Fprintf(w, "precompiled %s %t %d %s\n", name, ok, len(p.VarOffsets), strings.Join(ws, ","))
	}
	_, ok := GetPrecompiled("nope")
	fmt.Fprintf(w, "precompiled nope %t\n", ok)
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// ptFile is a memmap.File over a memfd; the engine only calls DataFD.
type ptFile struct {
	memmap.File
	fd int
}

func (f *ptFile) DataFD(fr memmap.FileRange) (int, error) { return f.fd, nil }

// ptMM is the memory manager of the scenario. CopyIn fails, so faults are
// never CPUID instructions.
type ptMM struct {
	platform.MemoryManager
	as platform.AddressSpace
}

func (m *ptMM) AddressSpace() platform.AddressSpace { return m.as }

func (m *ptMM) CopyIn(ctx pkgcontext.Context, addr hostarch.Addr, dst []byte, opts usermem.IOOpts) (int, error) {
	return 0, unix.EFAULT
}

type ptCtx struct{ pkgcontext.Context }

func (c ptCtx) Value(key any) any {
	if key == cpuid.CtxFeatureSet {
		return cpuid.HostFeatureSet()
	}
	return c.Context.Value(key)
}

const (
	ptCodeAddr  = 0x400000
	ptStackAddr = 0x500000
)

// ptSnippets are the guest code snippets by page offset.
var ptSnippets = []struct {
	off  int
	code string
}{
	{0x00, "b827000000" + "bf07000000" + "0f05" + "cc"},                   // mov eax, 39; mov edi, 7; syscall; int3
	{0x10, "48b88877665544332211" + "66480f6ec0" + "b827000000" + "0f05"}, // mov rax, imm64; movq xmm0, rax; mov eax, 39; syscall
	{0x30, "488b042500006000"},                                            // mov rax, [0x600000]
	{0x40, "b800007000" + "ffe0"},                                         // mov eax, 0x700000; jmp rax
	{0x50, "ebfe"},                                                        // jmp $
	{0x60, "89042500004000"},                                              // mov [0x400000], eax
	{0x70, "50" + "5b" + "b827000000" + "0f05"},                           // push rax; pop rbx; mov eax, 39; syscall
}

// ptCode returns the guest code, up to the end of the last snippet.
func ptCode() []byte {
	code := make([]byte, 0x80)
	end := 0
	for _, s := range ptSnippets {
		b, err := hex.DecodeString(s.code)
		if err != nil {
			panic(err)
		}
		copy(code[s.off:], b)
		end = s.off + len(b)
	}
	return code[:end]
}

func ptAccess(at hostarch.AccessType) string {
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

// ptFlagsMask keeps the flags that guest code determines (CF, PF, AF, ZF,
// SF, TF, IF, DF, OF); the CPU may set others, such as RF, on faults.
const ptFlagsMask = 0xfd5

func ptE2E(w *bufio.Writer) error {
	cpuid.Initialize()
	p, err := New()
	if err != nil {
		return err
	}
	fd, err := unix.MemfdCreate("ptrace-e2e", 0)
	if err != nil {
		return err
	}
	if err := unix.Ftruncate(fd, 2*hostarch.PageSize); err != nil {
		return err
	}
	code := ptCode()
	if _, err := unix.Pwrite(fd, code, 0); err != nil {
		return err
	}
	fmt.Fprintf(w, "code %x %x %x\n", ptCodeAddr, ptStackAddr, code)
	f := &ptFile{fd: fd}
	ctx := ptCtx{pkgcontext.Background()}
	mapAll := func(as platform.AddressSpace) error {
		if err := as.MapFile(ptCodeAddr, f, memmap.FileRange{Start: 0, End: hostarch.PageSize}, hostarch.ReadExecute, false); err != nil {
			return err
		}
		return as.MapFile(ptStackAddr, f, memmap.FileRange{Start: hostarch.PageSize, End: 2 * hostarch.PageSize}, hostarch.ReadWrite, true)
	}
	as, err := p.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		return err
	}
	if err := mapAll(as); err != nil {
		return err
	}
	mm := &ptMM{as: as}
	c := p.NewContext(ctx).(*context)
	ac := arch.New(arch.Host)
	regs := &ac.StateData().Regs

	sw := func(label string) {
		si, at, err := c.Switch(ctx, mm, ac, 0)
		kind := "sys"
		var signo, code int32
		var addr uint64
		if err == platform.ErrContextSignal {
			kind = "sig"
			signo, code, addr = si.Signo, si.Code, si.Addr()
		} else if err != nil {
			kind = "err"
		}
		codeText := fmt.Sprint(code)
		if linux.Signal(signo) == platform.SignalInterrupt {
			// An interrupt comes from this process; the fields hold its pid.
			codeText = "u"
			if code > 0 {
				codeText = "k"
			}
			addr = 0
		}
		r := *regs
		r.Eflags &= ptFlagsMask
		r.R11 &= ptFlagsMask
		fpb := ac.FloatingPointData().Slice()
		fmt.Fprintf(w, "sw %s %s %d %s %x %s %x %s\n", label, kind, signo, codeText, addr, ptAccess(at), fpb[160:168], ptRegs(&r))
	}
	start := func(off uint64) {
		regs.Rip = ptCodeAddr + off
		regs.Rsp = ptStackAddr + hostarch.PageSize - 64
	}

	start(0)
	sw("syscall")
	regs.Rax = 1234
	sw("int3")
	start(0x10)
	sw("fp")
	start(0x70)
	regs.Rax = 0x55
	sw("stack")
	start(0x30)
	sw("read1")
	sw("read2")
	as.Unmap(0x600000, hostarch.PageSize)
	sw("read3")
	start(0x40)
	sw("exec")
	start(0x60)
	sw("write1")
	sw("write2")
	start(0)
	c.Interrupt()
	sw("pending")
	start(0x50)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(50 * time.Millisecond):
				if c.thread.Load() != nil {
					c.Interrupt()
					return
				}
			}
		}
	}()
	sw("async")
	close(done)

	// Pool accounting: a released subprocess returns to the pool unmapped.
	fmt.Fprintf(w, "pool before %d\n", ptPoolLen())
	as.Release()
	for i := 0; ptPoolLen() == 0 && i < 1000; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	fmt.Fprintf(w, "pool released %d\n", ptPoolLen())
	as2, err := p.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "pool reuse %t %d\n", as2 == as, ptPoolLen())
	mm.as = as2
	start(0)
	sw("unmapped")
	if err := mapAll(as2); err != nil {
		return err
	}
	start(0)
	sw("remapped")
	as3, err := p.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "pool new %t %d\n", as3 == as2, ptPoolLen())
	if err := mapAll(as3); err != nil {
		return err
	}
	mm.as = as3
	start(0)
	sw("fresh")
	return nil
}

func ptPoolLen() int {
	globalPool.mu.Lock()
	defer globalPool.mu.Unlock()
	return len(globalPool.available)
}

func main() {
	dir := os.Args[1]
	f, err := os.Create(filepath.Join(dir, "amd64.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	ptPure(w)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	f.Close()

	f, err = os.Create(filepath.Join(dir, "e2e.txt"))
	if err != nil {
		panic(err)
	}
	w = bufio.NewWriter(f)
	if err := ptE2E(w); err != nil {
		panic(err)
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	f.Close()
}
