package kernelgolden

// seccomp.txt attaches seccomp filters to tasks and runs syscalls through
// them: every SECCOMP_RET action, TSYNC, inheritance on clone and execve,
// the length limit, fixed actions, and filter descriptions. Init never has
// a filter; each block runs in a child.

import (
	"fmt"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
)

// kernelSeccompProgram returns program i of the script. Offsets index
// seccomp_data: nr at 0, arch at 4, the instruction pointer at 8, and
// argument j at 16+8j.
func kernelSeccompProgram(i int) bpf.Program {
	ld := func(off uint32) bpf.Instruction { return bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, off) }
	ret := func(k uint32) bpf.Instruction { return bpf.Stmt(bpf.Ret|bpf.K, k) }
	jeq := func(k uint32, jt, jf uint8) bpf.Instruction { return bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, k, jt, jf) }
	// onNr returns action for syscall nr and allows the others.
	onNr := func(nr, action uint32) []bpf.Instruction {
		return []bpf.Instruction{ld(0), jeq(nr, 0, 1), ret(action), ret(uint32(linux.SECCOMP_RET_ALLOW))}
	}
	var insns []bpf.Instruction
	switch i {
	case 0:
		insns = []bpf.Instruction{ret(uint32(linux.SECCOMP_RET_ALLOW))}
	case 1:
		insns = []bpf.Instruction{
			ld(0),
			jeq(112, 0, 1), ret(uint32(linux.SECCOMP_RET_ERRNO) | 13),
			jeq(999, 0, 1), ret(uint32(linux.SECCOMP_RET_TRAP) | 7),
			ret(uint32(linux.SECCOMP_RET_ALLOW)),
		}
	case 2:
		insns = []bpf.Instruction{
			ld(0), jeq(62, 0, 3),
			ld(24), jeq(10, 0, 1), ret(uint32(linux.SECCOMP_RET_ERRNO) | 1),
			ret(uint32(linux.SECCOMP_RET_ALLOW)),
		}
	case 3:
		insns = onNr(999, uint32(linux.SECCOMP_RET_KILL_THREAD))
	case 4:
		insns = onNr(999, uint32(linux.SECCOMP_RET_KILL_PROCESS))
	case 5:
		insns = onNr(112, uint32(linux.SECCOMP_RET_TRACE)|5)
	case 6:
		insns = onNr(112, uint32(linux.SECCOMP_RET_LOG))
	case 7:
		insns = onNr(999, uint32(linux.SECCOMP_RET_USER_NOTIF))
	case 8:
		insns = []bpf.Instruction{
			ld(4), jeq(linux.AUDIT_ARCH_X86_64, 1, 0), ret(uint32(linux.SECCOMP_RET_KILL_PROCESS)),
			ld(0), jeq(112, 0, 1), ret(uint32(linux.SECCOMP_RET_ERRNO) | 5),
			ret(uint32(linux.SECCOMP_RET_ALLOW)),
		}
	case 9:
		insns = []bpf.Instruction{ld(64), ret(uint32(linux.SECCOMP_RET_ALLOW))}
	case 10:
		insns = []bpf.Instruction{
			ld(0), jeq(999, 0, 3),
			ld(8), jeq(0x400000, 0, 1), ret(uint32(linux.SECCOMP_RET_ERRNO) | 9),
			ret(uint32(linux.SECCOMP_RET_ALLOW)),
		}
	case 12:
		for j := 0; j < 4095; j++ {
			insns = append(insns, ld(0))
		}
		insns = append(insns, ret(uint32(linux.SECCOMP_RET_ALLOW)))
	default:
		panic(fmt.Sprintf("no program %d", i))
	}
	p, err := bpf.Compile(insns, false)
	if err != nil {
		panic(fmt.Sprintf("program %d: %v", i, err))
	}
	return p
}

// kernelSeccompFilter returns filter i: program i, except that filter 11 is
// program 1 with fixed actions for setsid and tkill.
func kernelSeccompFilter(i int) kernel.SyscallFilter {
	if i == 11 {
		return kernel.NewSyscallFilterWithFixedActions(linux.AUDIT_ARCH_X86_64, kernelSeccompProgram(1), func(sysno int32) (linux.BPFAction, bool) {
			switch sysno {
			case 112:
				return linux.SECCOMP_RET_ERRNO | 14, true
			case 200:
				return linux.SECCOMP_RET_ALLOW, true
			}
			return 0, false
		})
	}
	return kernel.NewSyscallFilter(kernelSeccompProgram(i))
}

func kernelSeccompSyscalls(table map[uintptr]kernel.Syscall) {
	sc := func(name string, fn kernel.SyscallFn) kernel.Syscall { return kernel.Syscall{Name: name, Fn: fn} }
	table[317] = sc("seccomp", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		if a[0].Int() != 0 {
			return 0, t.AppendSyscallFilterAndTsync(kernelSeccompProgram(int(a[1].Int()))), nil
		}
		return 0, nil, t.AppendSyscallFilter(kernelSeccompFilter(int(a[1].Int())), false)
	})
	table[1001] = sc("nnp", func(t *kernel.Task, _ uintptr, _ arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		t.SetNoNewPrivs()
		return 0, nil, nil
	})
}

func (f *kernelFixture) seccompOp(fs []string, n func(int) uint64) bool {
	tid := func() int { return int(n(1)) }
	switch fs[0] {
	case "seccomp":
		f.syscall(tid(), 317, n(2), n(3))
	case "nnp":
		f.syscall(tid(), 1001)
	case "sfstr":
		for _, line := range strings.Split(strings.TrimSuffix(kernelSeccompFilter(int(n(1))).String(), "\n"), "\n") {
			fmt.Fprintf(f.w, "  | %s\n", line)
		}
	default:
		return f.identityOp(fs, n)
	}
	return true
}

func kernelSeccompGolden(t *testing.T, path string) {
	kernelScriptGolden(t, path, false, false, kernelSeccompScript, func(f *kernelFixture) { f.seccomp = true })
}

// kernelSeccompScript lists the seccomp operations: "seccomp tid tsync
// filter" attaches a filter, "nnp tid" sets no_new_privs, and "sfstr
// filter" prints a filter's description.
var kernelSeccompScript = []string{
	"sigaction 1 31 h 0x0 0x0",
	"sfstr 1",
	"sfstr 11",
	"sfstr 2",
	// SECCOMP_RET_ERRNO and SECCOMP_RET_TRAP; threads inherit filters; TSYNC.
	"fork 1",
	"seccomp 2 0 1",
	"setsid 2",
	"nosys 2",
	"sigreturn 2",
	"clone 2 0x50f00 1",
	"seccomp 3 1 2",
	"kill 3 2 10",
	"kill 2 2 17",
	"nnp 3",
	"seccomp 3 1 0",
	"exitgroup 2 0",
	"wait 1 2 0x0",
	// SECCOMP_RET_KILL_THREAD and SECCOMP_RET_KILL_PROCESS.
	"fork 1",
	"seccomp 4 0 3",
	"nosys 4",
	"wait 1 4 0x0",
	"fork 1",
	"clone 5 0x50f00 1",
	"seccomp 6 0 4",
	"nosys 5",
	"nosys 6",
	"wait 1 5 0x0",
	// SECCOMP_RET_LOG allows; SECCOMP_RET_TRACE without a tracer fails.
	"fork 1",
	"seccomp 7 0 6",
	"setsid 7",
	"seccomp 7 0 5",
	"setsid 7",
	"exitgroup 7 0",
	"wait 1 7 0x0",
	// Unknown actions and filter errors kill the thread.
	"fork 1",
	"seccomp 8 0 7",
	"nosys 8",
	"wait 1 8 0x0",
	"fork 1",
	"seccomp 9 0 9",
	"nosys 9",
	"wait 1 9 0x0",
	// Instruction pointer and architecture checks; filters survive execve.
	"fork 1",
	"seccomp 10 0 10",
	"nosys 10",
	"seccomp 10 0 8",
	"setsid 10",
	"execve 10",
	"setsid 10",
	"nosys 10",
	"kill 1 10 9",
	"wait 1 10 0x0",
	// Fixed actions take precedence over the program.
	"fork 1",
	"seccomp 11 0 11",
	"setsid 11",
	"nosys 11",
	"sigreturn 11",
	"tkill 11 11 17",
	"kill 1 11 9",
	"wait 1 11 0x0",
	// The combined length limit.
	"fork 1",
	"seccomp 12 0 12",
	"seccomp 12 0 12",
	"seccomp 12 0 12",
	"seccomp 12 0 12",
	"seccomp 12 0 12",
	"seccomp 12 0 12",
	"seccomp 12 0 12",
	"seccomp 12 0 12",
	"seccomp 12 1 0",
	"kill 1 12 9",
	"wait 1 12 0x0",
	"killall 0",
}
