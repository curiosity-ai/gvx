package kernelgolden

// usertrap.txt drives the systrap usertrap.State against kernel tasks:
// syscall patching, the trap table, faults on patched and unpatched sites,
// RewindPC, the tracer check, and unpatching after a fork. It also covers
// the iovec, string, and I/O sequence helpers of task_usermem.go.

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/usertrap"
	"z.gfire.dev/gvx/pkg/usermem"
)

// kernelUsertraps holds the States the script creates, by number.
var kernelUsertraps map[int]*usertrap.State

// kernelUsertrapGolden writes usertrap.txt.
func kernelUsertrapGolden(t *testing.T, path string) {
	kernelUsertraps = make(map[int]*usertrap.State)
	kernelScriptGolden(t, path, false, false, kernelUsertrapScript, func(f *kernelFixture) { f.ptrace = true })
}

// kernelUsertrapTable returns the address of the trap table of t, or 0.
func kernelUsertrapTable(t *kernel.Task) hostarch.Addr {
	addr, _, err := t.MemoryManager().FindVMAByName(hostarch.AddrRange{Start: 0x60000, End: 0x70000}, "[usertrap]")
	if err != nil {
		return 0
	}
	return addr
}

// kernelUsertrapErr formats an error of the State.
func kernelUsertrapErr(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// altRel prints a as an offset in the alternate stack region when it is in
// it.
func (f *kernelFixture) altRel(a uint64) string {
	if f.alt != 0 && a >= uint64(f.alt) && a < uint64(f.alt)+16*hostarch.PageSize {
		return fmt.Sprintf("a+%#x", a-uint64(f.alt))
	}
	return fmt.Sprintf("%#x", a)
}

// kernelFmtRanges prints the ranges of an I/O sequence.
func kernelFmtRanges(ars hostarch.AddrRangeSeq) string {
	var parts []string
	n := ars.NumBytes()
	for ; !ars.IsEmpty(); ars = ars.Tail() {
		ar := ars.Head()
		parts = append(parts, fmt.Sprintf("%s:%#x", kernelCur.altRel(uint64(ar.Start)), ar.Length()))
	}
	return fmt.Sprintf("[%s] n=%#x", strings.Join(parts, " "), n)
}

// kernelUsermemSyscalls adds syscalls that call the task_usermem.go helpers
// and print what they return.
func kernelUsermemSyscalls(table map[uintptr]kernel.Syscall) {
	sc := func(name string, fn kernel.SyscallFn) kernel.Syscall { return kernel.Syscall{Name: name, Fn: fn} }
	table[1017] = sc("iovecs", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		addr := a[0].Pointer()
		var seq usermem.IOSequence
		var err error
		if a[2].Int() != 0 {
			seq, err = t.SingleIOSequence(addr, int(a[1].Int64()), usermem.IOOpts{})
		} else {
			seq, err = t.IovecsIOSequence(addr, int(a[1].Int()), usermem.IOOpts{})
		}
		if err != nil {
			return 0, nil, err
		}
		kernelSetExtra(t, kernelFmtRanges(seq.Addrs))
		return 0, nil, nil
	})
	table[1018] = sc("strin", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		str, err := t.CopyInString(a[0].Pointer(), int(a[1].Int()))
		kernelSetExtra(t, fmt.Sprintf("s=%q", str))
		return uintptr(len(str)), nil, err
	})
	table[1019] = sc("vecin", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		v, err := t.CopyInVector(a[0].Pointer(), int(a[1].Int()), int(a[2].Int()))
		var parts []string
		for _, e := range v {
			parts = append(parts, fmt.Sprintf("%q", e))
		}
		kernelSetExtra(t, fmt.Sprintf("v=[%s] nil=%v", strings.Join(parts, " "), v == nil))
		return uintptr(len(v)), nil, err
	})
	table[1020] = sc("iovout", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		ars := []hostarch.AddrRange{
			{Start: a[1].Pointer(), End: a[1].Pointer() + hostarch.Addr(a[2].Uint64())},
			{Start: a[3].Pointer(), End: a[3].Pointer() + hostarch.Addr(a[4].Uint64())},
		}
		return 0, nil, t.CopyOutIovecs(a[0].Pointer(), hostarch.AddrRangeSeqFromSlice(ars))
	})
}

// usertrapOp runs a usertrap operation on the task goroutine of its tid.
// Offsets are in the alternate stack region; "T+<hex>" in the output is an
// offset in the trap table, whose address is random.
func (f *kernelFixture) usertrapOp(fs []string) bool {
	n := func(i int) uint64 { return f.kernelAddr(fs[i]) }
	switch fs[0] {
	case "iov":
		f.syscall(int(n(1)), 1017, n(2), n(3), 0)
		return true
	case "sio":
		f.syscall(int(n(1)), 1017, n(2), n(3), 1)
		return true
	case "strin":
		f.syscall(int(n(1)), 1018, n(2), n(3))
		return true
	case "vecin":
		f.syscall(int(n(1)), 1019, n(2), n(3), n(4))
		return true
	case "iovout":
		f.syscall(int(n(1)), 1020, n(2), n(3), n(4), n(5), n(6))
		return true
	case "utnew", "utpatch", "utfault", "utrewind", "utunpatch", "utshow", "utcode", "utdisable":
	default:
		return false
	}
	id, tid := int(n(1)), int(n(2))
	f.run(tid, func(t *kernel.Task) {
		ac := t.Arch()
		regs := &ac.StateData().Regs
		mm := t.MemoryManager()
		s := kernelUsertraps[id]
		rel := func(a uint64) string {
			if table := uint64(kernelUsertrapTable(t)); table != 0 && a >= table && a < table+0x10000 {
				return fmt.Sprintf("T+%#x", a-table)
			}
			if a >= uint64(f.alt) && a < uint64(f.alt)+16*hostarch.PageSize {
				return fmt.Sprintf("a+%#x", a-uint64(f.alt))
			}
			return fmt.Sprintf("%#x", a)
		}
		switch fs[0] {
		case "utnew":
			kernelUsertraps[id] = usertrap.New(fs[3] == "1")
			fmt.Fprintf(f.w, "  ut %d disabled=%v\n", id, kernelUsertraps[id].Disabled())
		case "utdisable":
			s.Disable()
			fmt.Fprintf(f.w, "  ut %d disabled=%v\n", id, s.Disabled())
		case "utcode":
			// "mov $sysno, %eax; syscall" at a+off.
			code := [7]byte{0xb8, 0, 0, 0, 0, 0x0f, 0x05}
			binary.LittleEndian.PutUint32(code[1:], uint32(n(4)))
			if _, err := t.CopyOutBytes(hostarch.Addr(n(3)), code[:]); err != nil {
				f.t.Fatalf("utcode: %v", err)
			}
		case "utpatch":
			regs.Rip = n(3) + 7
			regs.Rax, regs.Orig_rax = n(4), n(4)
			err := s.PatchSyscall(t, ac, mm)
			fmt.Fprintf(f.w, "  ut %d patch err=%s\n", id, kernelUsertrapErr(err))
		case "utfault":
			regs.Rip = n(3)
			regs.Rax, regs.Orig_rax = n(4), 0
			err := s.HandleFault(t, ac, mm)
			fmt.Fprintf(f.w, "  ut %d fault err=%s ip=%s rax=%#x orig_rax=%#x\n", id, kernelUsertrapErr(err), rel(regs.Rip), regs.Rax, regs.Orig_rax)
		case "utrewind":
			var ip uint64
			if fs[3] == "T" {
				ip = uint64(kernelUsertrapTable(t)) + n(4)
			} else {
				ip = n(3)
			}
			got, err := s.RewindPC(t, hostarch.Addr(ip), mm)
			fmt.Fprintf(f.w, "  ut %d rewind %s err=%s\n", id, rel(uint64(got)), kernelUsertrapErr(err))
		case "utunpatch":
			err := s.UnpatchSyscalls(t, mm)
			fmt.Fprintf(f.w, "  ut %d unpatch err=%s disabled=%v\n", id, kernelUsertrapErr(err), s.Disabled())
		case "utshow":
			// The patch site at a+off, then the table header and the traps
			// that point at a site.
			var code [7]byte
			if _, err := t.CopyInBytes(hostarch.Addr(n(3)), code[:]); err != nil {
				f.t.Fatalf("utshow: %v", err)
			}
			line := fmt.Sprintf("  ut site %x %s", code[:3], rel(uint64(binary.LittleEndian.Uint32(code[3:]))))
			table := kernelUsertrapTable(t)
			if table == 0 {
				fmt.Fprintf(f.w, "%s table=none\n", line)
				return
			}
			buf := make([]byte, 256*80)
			if _, err := mm.CopyIn(t, table, buf, usermem.IOOpts{IgnorePermissions: true}); err != nil {
				f.t.Fatalf("utshow table: %v", err)
			}
			next := binary.LittleEndian.Uint32(buf)
			var traps []string
			for i := uint64(1); i < uint64(next) && i < 256; i++ {
				e := buf[i*80 : (i+1)*80]
				if binary.LittleEndian.Uint64(e) != uint64(table)+i*80+8 {
					traps = append(traps, fmt.Sprintf("%d:skip", i))
					continue
				}
				traps = append(traps, fmt.Sprintf("%d:%s/%d", i, rel(binary.LittleEndian.Uint64(e[40:])), binary.LittleEndian.Uint32(e[58:])))
			}
			fmt.Fprintf(f.w, "%s next=%d traps=[%s]\n", line, next, strings.Join(traps, " "))
		}
	})
	return true
}

// kernelUsertrapScript lists the usertrap operations: "utnew id tid
// disabled", "utcode id tid off sysno", "utpatch id tid off sysno",
// "utfault id tid ip rax", "utrewind id tid ip" or "utrewind id tid T
// off", "utunpatch id tid", "utshow id tid off", and "utdisable id tid".
var kernelUsertrapScript = []string{
	"fork 1",
	"utnew 1 2 0",
	"utshow 1 2 a+0x1000",
	// A site that is not a patchable syscall stays.
	"utpatch 1 2 a+0x1000 39",
	"utshow 1 2 a+0x1000",
	// The first patch maps the table.
	"utcode 1 2 a+0x1000 39",
	"utpatch 1 2 a+0x1000 39",
	"utshow 1 2 a+0x1000",
	"utpatch 1 2 a+0x1000 39",
	"utcode 1 2 a+0x1010 186",
	"utpatch 1 2 a+0x1010 186",
	"utshow 1 2 a+0x1010",
	// RewindPC maps trampoline entries back to call sites.
	"utrewind 1 2 a+0x1017",
	"utrewind 1 2 T 0x58",
	"utrewind 1 2 T 0xa8",
	"utrewind 1 2 T 0x50",
	"utrewind 1 2 T 0x5c",
	"utrewind 1 2 T 0xf8",
	// Faults on patched sites restart or run the syscall.
	"utfault 1 2 a+0x1005 39",
	"utfault 1 2 a+0x1005 219",
	"utfault 1 2 a+0x1006 39",
	"utfault 1 2 0x3 39",
	// A traced task is not patched.
	"ptrace 1 0x4206 2 0 0",
	"utcode 1 2 a+0x1020 0",
	"utpatch 1 2 a+0x1020 0",
	"utshow 1 2 a+0x1020",
	"ptrace 1 0x4207 2 0 0",
	"wait 1 2 0x40000000",
	"ptrace 1 17 2 0 0",
	// A forked address space recovers the patches from the table.
	"fork 2",
	"utnew 2 3 0",
	"utshow 2 3 a+0x1000",
	"utunpatch 2 3",
	"utshow 2 3 a+0x1000",
	"utshow 2 3 a+0x1010",
	"utpatch 2 3 a+0x1000 39",
	"utfault 2 3 a+0x1000 39",
	"utfault 2 3 a+0x1005 219",
	"utfault 2 3 a+0x1005 39",
	"utunpatch 2 3",
	// Breakpoints at the restored instructions still count as restored.
	"poke 3 a+0x1000 0x50f00000027cc",
	"utfault 2 3 a+0x1000 39",
	"utfault 2 3 a+0x1005 39",
	// The original space still has its patches; unpatching reverts them.
	"utshow 1 2 a+0x1000",
	"utunpatch 1 2",
	"utshow 1 2 a+0x1000",
	"utshow 1 2 a+0x1010",
	"utfault 1 2 a+0x1000 39",
	"utfault 1 2 a+0x1020 39",
	"utunpatch 1 2",
	// A disabled State does not patch.
	"fork 1",
	"utnew 3 4 1",
	"utcode 3 4 a+0x1000 39",
	"utpatch 3 4 a+0x1000 39",
	"utshow 3 4 a+0x1000",
	"utunpatch 3 4",
	"utnew 4 4 0",
	"utdisable 4 4",
	"utpatch 4 4 a+0x1000 39",
	"utshow 4 4 a+0x1000",
	// iovecs and I/O sequences.
	"poke 1 a+0x2000 a+0x3000",
	"poke 1 a+0x2008 0x10",
	"poke 1 a+0x2010 a+0x3100",
	"poke 1 a+0x2018 0x20",
	"iov 1 a+0x2000 2",
	"iov 1 a+0x2000 1",
	"iov 1 a+0x2000 0",
	"iov 1 a+0x2000 3",
	"iov 1 a+0x2000 1025",
	"iov 1 a+0x2000 -1",
	"poke 1 a+0x2018 -0x8000000000000000",
	"iov 1 a+0x2000 2",
	"poke 1 a+0x2018 0x7fffffffffffffff",
	"iov 1 a+0x2000 2",
	"poke 1 a+0x2018 0x7ffff000",
	"iov 1 a+0x2000 2",
	"poke 1 a+0x2008 0x7ffff800",
	"iov 1 a+0x2000 1",
	"iov 1 0x0 2",
	"iov 1 -0x8 2",
	"sio 1 a+0x3000 0x10",
	"sio 1 a+0x3000 0x100000000",
	"sio 1 -0x1000 0x2000",
	"sio 1 a+0x3000 -1",
	"iovout 1 a+0x2200 a+0x4000 0x10 a+0x5000 0x20",
	"iov 1 a+0x2200 2",
	"iovout 1 -0x10 a+0x4000 0x10 a+0x5000 0x20",
	// Strings and string vectors.
	"poke 1 a+0x3000 0x6f6c6c6568",
	"poke 1 a+0x3010 0x646c726f77",
	"strin 1 a+0x3000 64",
	"strin 1 a+0x3000 3",
	"strin 1 0x0 64",
	"poke 1 a+0x2100 a+0x3000",
	"poke 1 a+0x2108 a+0x3010",
	"poke 1 a+0x2110 0x0",
	"vecin 1 a+0x2100 64 100",
	"vecin 1 a+0x2100 64 6",
	"vecin 1 a+0x2100 64 8",
	"vecin 1 a+0x2100 3 100",
	"vecin 1 a+0x2110 64 100",
	"poke 1 a+0x2108 0x8",
	"vecin 1 a+0x2100 64 100",
	"killall 0",
}
