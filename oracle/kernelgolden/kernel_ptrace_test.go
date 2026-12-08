package kernelgolden

// ptrace.txt traces tasks: PTRACE_ATTACH, PTRACE_SEIZE, and PTRACE_TRACEME;
// signal-delivery, syscall, group, and event stops; register and memory
// access; PTRACE_LISTEN and PTRACE_INTERRUPT; detach, kill, and tracer exit.

import (
	"encoding/binary"
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// kernelPtraceGolden writes ptrace.txt.
func kernelPtraceGolden(t *testing.T, path string) {
	kernelScriptGolden(t, path, false, false, kernelPtraceScript, func(f *kernelFixture) { f.ptrace = true })
}

// kernelPtraceSyscalls adds ptrace(2). After a successful request that
// writes the tracer's memory at data, it prints what was written.
func kernelPtraceSyscalls(table map[uintptr]kernel.Syscall) {
	table[101] = kernel.Syscall{Name: "ptrace", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		req := a[0].Int64()
		pid := kernel.ThreadID(a[1].Int())
		addr := hostarch.Addr(a[2].Pointer())
		data := hostarch.Addr(a[3].Pointer())
		if req == linux.PTRACE_ATTACH || req == linux.PTRACE_SEIZE {
			ctrl, err := t.PtraceAttach(req, pid, addr, data)
			return 0, ctrl, err
		}
		if err := t.Ptrace(req, pid, addr, data); err != nil {
			return 0, nil, err
		}
		read := func(n int) []byte {
			b := make([]byte, n)
			if _, err := t.CopyInBytes(data, b); err != nil {
				panic(fmt.Sprintf("read tracer memory: %v", err))
			}
			return b
		}
		le := binary.LittleEndian
		switch req {
		case linux.PTRACE_PEEKTEXT, linux.PTRACE_PEEKDATA, linux.PTRACE_PEEKUSR, linux.PTRACE_GETEVENTMSG, linux.PTRACE_GETSIGMASK:
			kernelSetExtra(t, fmt.Sprintf("word=%#x", le.Uint64(read(8))))
		case linux.PTRACE_GETREGS:
			// user_regs_struct: rax at 10, rdx at 12, rsi at 13, rdi at 14,
			// orig_rax at 15, cs at 17, eflags at 18, ss at 20.
			b := read(27 * 8)
			r := func(i int) uint64 { return le.Uint64(b[i*8:]) }
			kernelSetExtra(t, fmt.Sprintf("orig_rax=%#x rax=%#x rdi=%#x rsi=%#x rdx=%#x cs=%#x eflags=%#x ss=%#x",
				r(15), r(10), r(14), r(13), r(12), r(17), r(18), r(20)))
		case linux.PTRACE_GETREGSET, linux.PTRACE_SETREGSET:
			b := read(16)
			kernelSetExtra(t, fmt.Sprintf("iov=%s,%#x", kernelCur.altRel(le.Uint64(b)), le.Uint64(b[8:])))
		case linux.PTRACE_GETSIGINFO:
			b := read(32)
			kernelSetExtra(t, fmt.Sprintf("si=%d,%d,%d,%d,%d", int32(le.Uint32(b[0:])), int32(le.Uint32(b[4:])),
				int32(le.Uint32(b[8:])), int32(le.Uint32(b[16:])), int32(le.Uint32(b[20:]))))
		}
		return 0, nil, nil
	}}
}

// ptraceOp runs "ptrace tid req pid addr data". Operands are numbers or
// "a+<hex>" offsets in the alternate stack region.
func (f *kernelFixture) ptraceOp(fs []string) bool {
	if fs[0] != "ptrace" {
		return f.usertrapOp(fs)
	}
	var args [5]uint64
	for i := range args {
		args[i] = f.kernelAddr(fs[1+i])
	}
	f.syscall(int(args[0]), 101, args[1], args[2], args[3], args[4])
	return true
}

// kernelPtraceRegs pokes value into the user_regs_struct that GETREGS wrote
// at a+0x800, at register index i.
func kernelPtraceRegs(tid, i int, value string) string {
	return fmt.Sprintf("poke %d a+%#x %s", tid, 0x800+8*i, value)
}

// kernelPtraceScript lists the ptrace operations. Requests and options are
// numbers: ATTACH 16, SEIZE 0x4206, TRACEME 0, CONT 7, SYSCALL 24, SYSEMU
// 31, DETACH 17, KILL 8, INTERRUPT 0x4207, LISTEN 0x4208, GETREGS 12,
// SETREGS 13, PEEKDATA 2, POKEDATA 5, PEEKUSR 3, POKEUSR 6, SETOPTIONS
// 0x4200, GETEVENTMSG 0x4201, GETSIGINFO 0x4202, SETSIGINFO 0x4203,
// GETSIGMASK 0x420a, SETSIGMASK 0x420b. Waits use __WALL (0x40000000).
var kernelPtraceScript = []string{
	// PTRACE_ATTACH, signal-delivery-stops, and register and memory access.
	"fork 1",
	"sigaction 2 12 h 0x0 0x0",
	"ptrace 1 16 2 0 0",
	"ptrace 1 16 2 0 0",
	"wait 1 2 0x40000000",
	"ptrace 1 12 2 0 a+0x800",
	"ptrace 1 5 2 a+0x100 0x1122334455667788",
	"ptrace 1 2 2 a+0x100 a+0x900",
	"ptrace 1 3 2 0x78 a+0x900",
	"ptrace 1 3 2 0x79 a+0x900",
	"ptrace 1 6 2 0x50 0x77",
	"ptrace 1 12 2 0 a+0x800",
	"ptrace 1 0x4202 2 0 a+0xa00",
	"ptrace 1 0x420a 2 8 a+0xa80",
	"ptrace 1 0x420a 2 4 a+0xa80",
	"poke 1 a+0xa80 0x400",
	"ptrace 1 0x420b 2 8 a+0xa80",
	"ptrace 1 0x420a 2 8 a+0xa80",
	"ptrace 1 7 2 0 0",
	"ptrace 1 12 2 0 a+0x800",
	"kill 1 2 10",
	"wait 1 2 0x40000000",
	"ptrace 1 0x4202 2 0 a+0xa00",
	"ptrace 1 7 2 0 12",
	"sigreturn 2",
	"tkill 1 2 19",
	"wait 1 2 0x40000000",
	"ptrace 1 17 2 0 0",
	"ptrace 1 12 2 0 a+0x800",
	"exitgroup 2 0",
	"wait 1 2 0x0",
	// PTRACE_TRACEME, the legacy exec SIGTRAP, syscall stops with
	// TRACESYSGOOD, skipping a syscall with SETREGS, PTRACE_SYSEMU, and
	// PTRACE_EVENT_EXIT.
	"fork 1",
	"ptrace 3 0 0 0 0",
	"ptrace 3 0 0 0 0",
	"execve 3",
	"wait 1 3 0x40000000",
	"ptrace 1 0x4200 3 0 0x51",
	"ptrace 1 24 3 0 0",
	"setsid 3",
	"wait 1 3 0x40000000",
	"ptrace 1 12 3 0 a+0x800",
	"ptrace 1 0x4202 3 0 a+0xa00",
	"ptrace 1 24 3 0 0",
	"wait 1 3 0x40000000",
	"ptrace 1 12 3 0 a+0x800",
	"ptrace 1 24 3 0 0",
	"setpgid 3 0 0",
	"wait 1 3 0x40000000",
	"ptrace 1 12 3 0 a+0x800",
	kernelPtraceRegs(1, 15, "-1"),
	kernelPtraceRegs(1, 10, "0x2a"),
	"ptrace 1 13 3 0 a+0x800",
	"ptrace 1 24 3 0 0",
	"wait 1 3 0x40000000",
	"ptrace 1 12 3 0 a+0x800",
	"ptrace 1 31 3 0 0",
	"setsid 3",
	"wait 1 3 0x40000000",
	"ptrace 1 7 3 0 0",
	"exitgroup 3 7",
	"wait 1 3 0x40000000",
	"ptrace 1 0x4201 3 0 a+0x900",
	"ptrace 1 7 3 0 0",
	"wait 1 3 0x40000000",
	// PTRACE_SEIZE with fork, vfork, and vfork-done events; children
	// attach automatically and start in PTRACE_EVENT_STOP.
	"fork 1",
	"ptrace 1 0x4206 4 1 0",
	"ptrace 1 0x4206 4 0 0x80000000",
	"ptrace 1 0x4206 4 0 0x2e",
	"fork 4",
	"wait 1 4 0x40000000",
	"ptrace 1 0x4201 4 0 a+0x900",
	"wait 1 5 0x40000000",
	"ptrace 1 0x4202 5 0 a+0xa00",
	"ptrace 1 7 4 0 0",
	"ptrace 1 7 5 0 0",
	"clone 4 0x4111 0",
	"wait 1 4 0x40000000",
	"ptrace 1 0x4201 4 0 a+0x900",
	"wait 1 6 0x40000000",
	"ptrace 1 7 4 0 0",
	"ptrace 1 7 6 0 0",
	"exitgroup 6 3",
	"wait 1 6 0x40000000",
	"wait 1 4 0x40000000",
	"ptrace 1 0x4201 4 0 a+0x900",
	"ptrace 1 7 4 0 0",
	"wait 1 4 0x40000000",
	"ptrace 1 7 4 0 0",
	"wait 4 6 0x0",
	// A killed tracee reports to its tracer first. Its traced parent stops
	// on the SIGCHLD, and PTRACE_KILL in that signal-delivery-stop kills it.
	"kill 1 5 9",
	"wait 1 5 0x40000000",
	"wait 1 4 0x40000000",
	"ptrace 1 8 4 0 0",
	"wait 1 4 0x40000000",
	"wait 1 5 0x0",
	// Group stops of a seized tracee whose parent is not the tracer:
	// PTRACE_EVENT_STOP, PTRACE_LISTEN, and SIGCONT; then PTRACE_INTERRUPT,
	// and PTRACE_KILL outside a signal-delivery-stop.
	"fork 1",
	"fork 7",
	"ptrace 1 0x4206 8 0 0",
	"kill 1 8 19",
	"wait 1 8 0x40000000",
	"ptrace 1 0x4208 8 0 0",
	"ptrace 1 7 8 0 19",
	"wait 1 8 0x40000000",
	"wait 7 8 0x2",
	"ptrace 1 0x4202 8 0 a+0xa00",
	"ptrace 1 0x4208 8 0 0",
	"ptrace 1 12 8 0 a+0x800",
	"kill 1 8 18",
	"wait 1 8 0x40000000",
	"ptrace 1 0x4202 8 0 a+0xa00",
	"ptrace 1 7 8 0 0",
	"wait 1 8 0x40000000",
	"ptrace 1 7 8 0 0",
	"wait 7 8 0x8",
	"ptrace 1 0x4207 8 0 0",
	"wait 1 8 0x40000000",
	"ptrace 1 0x4202 8 0 a+0xa00",
	"ptrace 1 8 8 0 0",
	"tkill 1 8 10",
	"wait 1 8 0x40000000",
	"ptrace 1 8 8 0 0",
	"wait 1 8 0x40000000",
	"wait 7 8 0x0",
	"exitgroup 7 0",
	"wait 1 7 0x0",
	// SECCOMP_RET_TRACE with PTRACE_O_TRACESECCOMP; the tracer skips the
	// second syscall.
	"fork 1",
	"seccomp 9 0 5",
	"ptrace 1 0x4206 9 0 0x80",
	"setsid 9",
	"wait 1 9 0x40000000",
	"ptrace 1 0x4201 9 0 a+0x900",
	"ptrace 1 7 9 0 0",
	"setsid 9",
	"wait 1 9 0x40000000",
	"ptrace 1 12 9 0 a+0x800",
	kernelPtraceRegs(1, 15, "-1"),
	kernelPtraceRegs(1, 10, "0x63"),
	"ptrace 1 13 9 0 a+0x800",
	"ptrace 1 7 9 0 0",
	"ptrace 1 0x4207 9 0 0",
	"wait 1 9 0x40000000",
	"ptrace 1 0x4203 9 0 a+0xa00",
	"ptrace 1 17 9 0 0",
	"exitgroup 9 0",
	"wait 1 9 0x0",
	// Errors, credential checks, and a second attach to a traced task.
	"ptrace 1 16 1 0 0",
	"ptrace 1 16 99 0 0",
	"ptrace 1 7 99 0 0",
	"fork 1",
	"fork 10",
	"ptrace 1 0x4206 11 0 0",
	"ptrace 10 16 11 0 0",
	"ptrace 10 7 11 0 0",
	"ptrace 10 8 11 0 0",
	"ptrace 10 0x4207 11 0 0",
	"setresuid 10 5 5 5",
	"ptrace 10 16 1 0 0",
	"ptrace 1 0x4207 11 0 0",
	"wait 1 11 0x40000000",
	"ptrace 1 0x4200 11 0 0x80000000",
	"ptrace 1 17 11 0 10",
	"exitgroup 11 0",
	"wait 10 11 0x0",
	"exitgroup 10 0",
	"wait 1 10 0x0",
	// Tracer exit: an attached tracee resumes; PTRACE_O_EXITKILL kills.
	"fork 1",
	"fork 12",
	"ptrace 12 16 13 0 0",
	"wait 12 13 0x40000000",
	"exitgroup 12 0",
	"wait 1 12 0x0",
	"exitgroup 13 0",
	"wait 1 13 0x0",
	"fork 1",
	"fork 14",
	"ptrace 14 0x4206 15 0 0x100000",
	"exitgroup 14 0",
	"wait 1 14 0x0",
	"wait 1 15 0x0",
	// Clone and exec events: a traced thread execs, taking over the
	// leader's TID, and the traced old leader is detached.
	"fork 1",
	"ptrace 1 0x4206 16 0 0x18",
	"clone 16 0x50f00 1",
	"wait 1 16 0x40000000",
	"ptrace 1 0x4201 16 0 a+0x900",
	"wait 1 17 0x40000000",
	"ptrace 1 7 16 0 0",
	"ptrace 1 7 17 0 0",
	"execve 17",
	"wait 1 16 0x40000000",
	"ptrace 1 0x4201 16 0 a+0x900",
	"ptrace 1 14 16 0 a+0xb00",
	"ptrace 1 15 16 0 a+0xb00",
	"ptrace 1 7 16 0 0",
	"exitgroup 16 0",
	"wait 1 16 0x0",
	// Register sets through iovecs.
	"fork 1",
	"ptrace 1 0x4206 18 0 0",
	"ptrace 1 0x4207 18 0 0",
	"wait 1 18 0x40000000",
	"poke 1 a+0xc00 a+0xd00",
	"poke 1 a+0xc08 0x200",
	"ptrace 1 0x4204 18 1 a+0xc00",
	"poke 1 a+0xc08 0x10",
	"ptrace 1 0x4204 18 1 a+0xc00",
	"ptrace 1 0x4204 18 2 a+0xc00",
	"ptrace 1 0x4204 18 0x99 a+0xc00",
	"poke 1 a+0xc08 0",
	"ptrace 1 0x4204 18 1 a+0xc00",
	"poke 1 a+0xc08 0x200",
	"ptrace 1 0x4204 18 1 a+0xc00",
	"ptrace 1 0x4205 18 1 a+0xc00",
	"poke 1 a+0xc08 0x10",
	"ptrace 1 0x4205 18 1 a+0xc00",
	"ptrace 1 0x4204 18 1 0x0",
	"ptrace 1 17 18 0 0",
	"exitgroup 18 0",
	"wait 1 18 0x0",
	"killall 0",
}
