//go:build ignore

// This file is not part of the oracle build. oracle/golden_ptrace.go copies
// it next to the arm64 helpers of .references/pkg/sentry/platform/ptrace,
// which compile against the arm64 shadow of pkg/sentry/arch.

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/ptraceshadow/arch"
)

func ptRegs(r *arch.Registers) string {
	var sb strings.Builder
	for i := 0; i < 31; i++ {
		fmt.Fprintf(&sb, "%x,", r.Regs[i])
	}
	fmt.Fprintf(&sb, "%x,%x,%x,%x", r.Sp, r.Pc, r.Pstate, r.TPIDR_EL0)
	return sb.String()
}

func ptRandValue(r *rand.Rand) uint64 {
	switch r.IntN(6) {
	case 0:
		return uint64(r.IntN(600))
	case 1:
		return uint64(-int64(r.IntN(600)))
	case 2:
		return r.Uint64() >> uint(r.IntN(64))
	case 3:
		// A restart errno, possibly with garbage in the upper half.
		v := uint64(-int64(512 + r.IntN(6)))
		if r.IntN(2) == 0 {
			v &= 0xffffffff
		}
		return v
	default:
		return r.Uint64()
	}
}

func ptRandRegs(r *rand.Rand) arch.Registers {
	var regs arch.Registers
	for i := 0; i < 31; i++ {
		regs.Regs[i] = ptRandValue(r)
	}
	regs.Sp = ptRandValue(r)
	regs.Pc = ptRandValue(r)
	regs.Pstate = ptRandValue(r)
	regs.TPIDR_EL0 = ptRandValue(r)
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

func main() {
	f, err := os.Create(filepath.Join(os.Args[1], "arm64.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	r := rand.New(rand.NewPCG(9102, 41))
	fmt.Fprintf(w, "const %d\n", initRegsRipAdjustment)
	for i := 0; i < 48; i++ {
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
	for i := 0; i < 64; i++ {
		regs := ptRandRegs(r)
		if r.IntN(3) == 0 {
			regs.Regs[8] = uint64(r.IntN(400))
		}
		in := regs
		updateSyscallRegs(&regs)
		fmt.Fprintf(w, "usr %s %s\n", ptRegs(&in), ptRegs(&regs))
	}
	for i := 0; i < 16; i++ {
		var regs arch.Registers
		regs.Regs[0] = ptRandValue(r)
		v, err := syscallReturnValue(&regs)
		fmt.Fprintf(w, "srv %x %x %s\n", regs.Regs[0], v, ptErr(err))
	}
	for i := 0; i < 16; i++ {
		var regs arch.Registers
		regs.Pstate = ptRandValue(r)
		fmt.Fprintf(w, "step %x %t\n", regs.Pstate, isSingleStepping(&regs))
	}
	for i := 0; i < 3; i++ {
		regs := ptRandRegs(r)
		fmt.Fprintf(w, "dump %s %q\n", ptRegs(&regs), dumpRegs(&regs))
	}
	for i := 0; i < 16; i++ {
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
	if err := w.Flush(); err != nil {
		panic(err)
	}
	f.Close()
}
