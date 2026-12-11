//go:build ignore

// This file is not part of the oracle build. oracle/golden_systrapeng.go
// copies it next to a copy of .references/pkg/sentry/platform/systrap,
// renamed to package main, so it reaches the engine and its unexported state.

package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	pkgcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/usermem"
)

// systrapengRegs formats the general purpose registers in field order.
func systrapengRegs(r *arch.Registers) string {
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

// systrapengFile is a memmap.File over a memfd. The engine calls DataFD, and
// the sub-block layer also MapInternal.
type systrapengFile struct {
	memmap.File
	fd   int
	maps map[uint64][]byte
}

func (f *systrapengFile) DataFD(fr memmap.FileRange) (int, error) { return f.fd, nil }

func (f *systrapengFile) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	b, ok := f.maps[fr.Start]
	if !ok {
		var err error
		b, err = unix.Mmap(f.fd, int64(fr.Start), int(hostarch.PageSize), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			return safemem.BlockSeq{}, err
		}
		f.maps[fr.Start] = b
	}
	return safemem.BlockSeqOf(safemem.BlockFromSafeSlice(b[:fr.Length()])), nil
}

// systrapengMM is the memory manager of the scenario. CopyIn fails, so faults
// are never CPUID instructions.
type systrapengMM struct {
	platform.MemoryManager
	as        platform.AddressSpace
	populated []uint64
}

func (m *systrapengMM) AddressSpace() platform.AddressSpace { return m.as }

// PopulateSubBlock implements platform.SubBlockPopulator. The scenario maps
// all of its memory up front, so the call only records the address.
func (m *systrapengMM) PopulateSubBlock(ctx pkgcontext.Context, addr hostarch.Addr) bool {
	m.populated = append(m.populated, uint64(addr))
	return false
}

func (m *systrapengMM) CopyIn(ctx pkgcontext.Context, addr hostarch.Addr, dst []byte, opts usermem.IOOpts) (int, error) {
	return 0, unix.EFAULT
}

type systrapengCtx struct{ pkgcontext.Context }

func (c systrapengCtx) Value(key any) any {
	if key == cpuid.CtxFeatureSet {
		return cpuid.HostFeatureSet()
	}
	return c.Context.Value(key)
}

const (
	systrapengCodeAddr  = 0x400000
	systrapengStackAddr = 0x500000
)

// systrapengSnippets are the guest code snippets by page offset.
var systrapengSnippets = []struct {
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
	{0x80, "66480f7ec3" + "b827000000" + "0f05"},                          // movq rbx, xmm0; mov eax, 39; syscall
	{0x90, "31c9" + "f7f1"},                                               // xor ecx, ecx; div ecx
	{0xa0, "0f0b"},                                                        // ud2
	{0xb0, "48c7c0e7000000" + "48c7c72a000000" + "0f05"},                  // mov rax, 231; mov rdi, 42; syscall
}

// systrapengCode returns the guest code, up to the end of the last snippet.
func systrapengCode() []byte {
	code := make([]byte, 0x100)
	end := 0
	for _, s := range systrapengSnippets {
		b, err := hex.DecodeString(s.code)
		if err != nil {
			panic(err)
		}
		copy(code[s.off:], b)
		end = s.off + len(b)
	}
	return code[:end]
}

func systrapengAccess(at hostarch.AccessType) string {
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

// systrapengFlagsMask keeps the flags that guest code determines (CF, PF, AF,
// ZF, SF, TF, IF, DF, OF); the CPU may set others, such as RF, on faults.
const systrapengFlagsMask = 0xfd5

func systrapengPoolLen() int {
	globalPool.mu.Lock()
	defer globalPool.mu.Unlock()
	return len(globalPool.available)
}

func systrapengE2E(w *bufio.Writer) error {
	cpuid.Initialize()
	p, err := New(platform.Options{})
	if err != nil {
		return err
	}
	fd, err := unix.MemfdCreate("systrap-e2e", 0)
	if err != nil {
		return err
	}
	if err := unix.Ftruncate(fd, 2*hostarch.PageSize); err != nil {
		return err
	}
	code := systrapengCode()
	if _, err := unix.Pwrite(fd, code, 0); err != nil {
		return err
	}
	fmt.Fprintf(w, "code %x %x %x\n", systrapengCodeAddr, systrapengStackAddr, code)
	f := &systrapengFile{fd: fd, maps: make(map[uint64][]byte)}
	ctx := systrapengCtx{pkgcontext.Background()}
	mapAll := func(as platform.AddressSpace) error {
		if err := as.MapFile(systrapengCodeAddr, f, memmap.FileRange{Start: 0, End: hostarch.PageSize}, hostarch.ReadExecute, false); err != nil {
			return err
		}
		return as.MapFile(systrapengStackAddr, f, memmap.FileRange{Start: hostarch.PageSize, End: 2 * hostarch.PageSize}, hostarch.ReadWrite, true)
	}
	fmt.Fprintf(w, "platform %d %t %t %t %d\n", p.MapUnit(), p.SupportsAddressSpaceIO(), p.HasCPUNumbers(), p.DetectsCPUPreemption(), p.MaxUserAddress()%hostarch.PageSize)
	as, err := p.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		return err
	}
	if err := mapAll(as); err != nil {
		return err
	}
	mm := &systrapengMM{as: as}
	c := p.NewContext(ctx).(*platformContext)
	ac := arch.New(arch.Host)
	regs := &ac.StateData().Regs

	swc := func(c *platformContext, ac *arch.Context64, label string) {
		regs := &ac.StateData().Regs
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
		if err := c.PullFullState(mm.as, ac); err != nil {
			kind = "pullerr"
		}
		r := *regs
		r.Eflags &= systrapengFlagsMask
		r.R11 &= systrapengFlagsMask
		fpb := ac.FloatingPointData().Slice()
		fmt.Fprintf(w, "sw %s %s %d %s %x %s %x %s\n", label, kind, signo, codeText, addr, systrapengAccess(at), fpb[160:168], systrapengRegs(&r))
	}
	sw := func(label string) { swc(c, ac, label) }
	start := func(regs *arch.Registers, off uint64) {
		regs.Rip = systrapengCodeAddr + off
		regs.Rsp = systrapengStackAddr + hostarch.PageSize - 64
	}

	start(regs, 0)
	sw("syscall")
	regs.Rax = 1234
	sw("int3")
	start(regs, 0x10)
	sw("fp")
	// The Sentry changes the FP state; the guest reads it back.
	binary.LittleEndian.PutUint64(ac.FloatingPointData().Slice()[160:], 0x0102030405060708)
	c.FullStateChanged()
	start(regs, 0x80)
	sw("fpin")
	start(regs, 0x70)
	regs.Rax = 0x55
	sw("stack")
	start(regs, 0x30)
	sw("read1")
	sw("read2")
	as.Unmap(0x600000, hostarch.PageSize)
	sw("read3")
	start(regs, 0x40)
	sw("exec")
	start(regs, 0x60)
	sw("write1")
	sw("write2")
	start(regs, 0x90)
	sw("fpe")
	start(regs, 0xa0)
	sw("ill")
	start(regs, 0xb0)
	sw("args")
	start(regs, 0)
	c.Interrupt()
	sw("pending")
	start(regs, 0x50)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(10 * time.Millisecond):
				// Interrupt once a stub thread runs the context.
				if sc := c.sharedContext.Load(); sc != nil && sc.threadID() != invalidThreadID && sc.isAcked() {
					c.Interrupt()
					return
				}
			}
		}
	}()
	sw("async")
	close(done)

	// A second context in the same address space.
	c2 := p.NewContext(ctx).(*platformContext)
	ac2 := arch.New(arch.Host)
	start(&ac2.StateData().Regs, 0)
	swc(c2, ac2, "second")
	start(regs, 0)
	sw("first")

	// Pool accounting: a released subprocess returns to the pool, unmapped,
	// once its contexts let it go.
	fmt.Fprintf(w, "pool before %d\n", systrapengPoolLen())
	as.Release()
	fmt.Fprintf(w, "pool released %d\n", systrapengPoolLen())
	c2.Release()
	c.Release()
	fmt.Fprintf(w, "pool contexts %d\n", systrapengPoolLen())
	as2, err := p.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "pool reuse %t %d\n", as2 == as, systrapengPoolLen())
	mm.as = as2
	start(regs, 0)
	sw("unmapped")
	if err := mapAll(as2); err != nil {
		return err
	}
	start(regs, 0)
	sw("remapped")
	as3, err := p.NewAddressSpace(platform.AddressSpaceOptions{})
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "pool new %t %d\n", as3 == as2, systrapengPoolLen())
	if err := mapAll(as3); err != nil {
		return err
	}
	mm.as = as3
	start(regs, 0)
	sw("fresh")
	// Moving the context released its slot in as2.
	as2.Release()
	fmt.Fprintf(w, "pool moved %d\n", systrapengPoolLen())
	if subBlocksForced {
		// The populate calls of the sub-block layer, in address order.
		slices.Sort(mm.populated)
		var addrs []string
		for _, a := range slices.Compact(slices.Clone(mm.populated)) {
			addrs = append(addrs, fmt.Sprintf("%x", a))
		}
		fmt.Fprintf(w, "populate %d %s\n", len(mm.populated), strings.Join(addrs, ","))
	}
	return nil
}

// systrapengFilters writes the platform syscall filters with fixed variables.
func systrapengFilters(w *bufio.Writer) error {
	info := (*Systrap)(nil).SeccompInfo()
	vars := precompiledseccomp.Values{}
	vars.SetUint64(sysmsgThreadPriorityVarName, 1)
	vars.SetUint64(selfPIDVarName, 4242)
	prog := &seccomp.Program{
		RuleSets: []seccomp.RuleSet{{Rules: info.SyscallFilters(vars), Action: seccomp.Allow}},
		Options: seccomp.ProgramOptions{
			DefaultAction: seccomp.Trap,
			BadArchAction: seccomp.KillProcess,
			HotSyscalls:   info.HottestSyscalls(),
		},
	}
	insns, _, err := prog.Build()
	if err != nil {
		return err
	}
	var sb strings.Builder
	for i, in := range insns {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%04x:%02x:%02x:%08x", in.OpCode, in.JumpIfTrue, in.JumpIfFalse, in.K)
	}
	fmt.Fprintf(w, "key %s\n", info.ConfigKey())
	fmt.Fprintf(w, "hot %v\n", info.HottestSyscalls())
	fmt.Fprintf(w, "build %d %s\n", len(insns), sb.String())
	return nil
}

func systrapengWrite(path string, fn func(*bufio.Writer) error) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	if err := fn(w); err != nil {
		panic(err)
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	f.Close()
}

func main() {
	dir := os.Args[1]
	if subBlocksForced {
		// The sub-block layer runs on this 4 KB host when forced.
		systrapengWrite(filepath.Join(dir, "e2e_subblocks.txt"), systrapengE2E)
		return
	}
	ff, err := os.Create(filepath.Join(dir, "filters.txt"))
	if err != nil {
		panic(err)
	}
	fw := bufio.NewWriter(ff)
	if err := systrapengFilters(fw); err != nil {
		panic(err)
	}
	if err := fw.Flush(); err != nil {
		panic(err)
	}
	ff.Close()

	f, err := os.Create(filepath.Join(dir, "e2e.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	if err := systrapengE2E(w); err != nil {
		panic(err)
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	f.Close()
}
