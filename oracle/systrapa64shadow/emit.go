//go:build ignore

// This file is not part of the oracle build. oracle/golden_systrapa64.go
// copies it next to the arm64 helpers of the systrap package, which compile
// against the arm64 shadow of pkg/sentry/arch. It writes helpers.txt.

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
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/sysmsg"
	"z.gfire.dev/gvx/systrapa64shadow/arch"
)

func a64Regs(r *arch.Registers) string {
	var sb strings.Builder
	for i := 0; i < 31; i++ {
		fmt.Fprintf(&sb, "%x,", r.Regs[i])
	}
	fmt.Fprintf(&sb, "%x,%x,%x,%x", r.Sp, r.Pc, r.Pstate, r.TPIDR_EL0)
	return sb.String()
}

func a64RandValue(r *rand.Rand) uint64 {
	switch r.IntN(6) {
	case 0:
		return uint64(r.IntN(600))
	case 1:
		return uint64(-int64(r.IntN(600)))
	case 2:
		return r.Uint64() >> uint(r.IntN(64))
	case 3:
		// A restart errno, possibly with garbage or zeros in the upper half.
		v := uint64(-int64(512 + r.IntN(6)))
		switch r.IntN(3) {
		case 0:
			v &= 0xffffffff
		case 1:
			v = v&0xffffffff | r.Uint64()<<32
		}
		return v
	default:
		return r.Uint64()
	}
}

func a64RandRegs(r *rand.Rand) arch.Registers {
	var regs arch.Registers
	for i := 0; i < 31; i++ {
		regs.Regs[i] = a64RandValue(r)
	}
	regs.Sp = a64RandValue(r)
	regs.Pc = a64RandValue(r)
	regs.Pstate = a64RandValue(r)
	regs.TPIDR_EL0 = a64RandValue(r)
	return regs
}

func a64Err(err error) string {
	if err == nil {
		return "0"
	}
	if e, ok := err.(unix.Errno); ok {
		return fmt.Sprintf("%d", uint64(e))
	}
	return "?" + err.Error()
}

func a64Insns(rules seccomp.SyscallRules, hot []uintptr) (string, error) {
	prog := &seccomp.Program{
		RuleSets: []seccomp.RuleSet{{Rules: rules, Action: seccomp.Allow}},
		Options: seccomp.ProgramOptions{
			DefaultAction: seccomp.Trap,
			BadArchAction: seccomp.KillProcess,
			HotSyscalls:   hot,
		},
	}
	insns, _, err := prog.Build()
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for i, in := range insns {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%04x:%02x:%02x:%08x", in.OpCode, in.JumpIfTrue, in.JumpIfFalse, in.K)
	}
	return fmt.Sprintf("%d %s", len(insns), sb.String()), nil
}

func main() {
	f, err := os.Create(filepath.Join(os.Args[1], "helpers.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	r := rand.New(rand.NewPCG(0x5a64, 77))

	fmt.Fprintf(w, "const %d %d %d %d %x %d %d\n", initRegsRipAdjustment, _NEW_STUB, _RUN_SYSCALL_LOOP, _RUN_SECCOMP_LOOP, uint32(rseqSig), TrapTableSize(), typicalCNTFRQ)

	for i := 0; i < 48; i++ {
		init := a64RandRegs(r)
		sysno := uintptr(r.IntN(500))
		n := r.IntN(8)
		args := make([]arch.SyscallArgument, n)
		var as []string
		for j := range args {
			args[j].Value = uintptr(a64RandValue(r))
			as = append(as, fmt.Sprintf("%x", args[j].Value))
		}
		if n == 0 {
			as = []string{"-"}
		}
		out := createSyscallRegs(&init, sysno, args...)
		fmt.Fprintf(w, "csr %s %d %s %s\n", a64Regs(&init), sysno, strings.Join(as, ","), a64Regs(&out))
	}

	states := []sysmsg.ContextState{sysmsg.ContextStateSyscall, sysmsg.ContextStateSyscallTrap, sysmsg.ContextStateFault}
	for i := 0; i < 96; i++ {
		regs := a64RandRegs(r)
		switch r.IntN(3) {
		case 0:
			regs.Regs[8] = uint64(r.IntN(400))
		case 1:
			regs.Regs[8] = uint64(r.IntN(400)) | r.Uint64()<<32
		}
		st := states[r.IntN(len(states))]
		in := regs
		updateSyscallRegs(&regs, st)
		fmt.Fprintf(w, "usr %s %d %s\n", a64Regs(&in), uint32(st), a64Regs(&regs))
	}

	for i := 0; i < 16; i++ {
		var regs arch.Registers
		regs.Regs[0] = a64RandValue(r)
		v, err := syscallReturnValue(&regs)
		fmt.Fprintf(w, "srv %x %x %s\n", regs.Regs[0], v, a64Err(err))
	}

	for i := 0; i < 3; i++ {
		regs := a64RandRegs(r)
		fmt.Fprintf(w, "dump %s %q\n", a64Regs(&regs), dumpRegs(&regs))
	}

	for i := 0; i < 8; i++ {
		t := &thread{initRegs: a64RandRegs(r)}
		in := t.initRegs
		t.adjustInitRegsRip()
		fmt.Fprintf(w, "adj %s %s\n", a64Regs(&in), a64Regs(&t.initRegs))
	}

	for i := 0; i < 8; i++ {
		regs := a64RandRegs(r)
		in := regs
		ppid := int32(r.Uint32())
		initChildProcessPPID(&regs, ppid)
		fmt.Fprintf(w, "ppid %s %d %s\n", a64Regs(&in), ppid, a64Regs(&regs))
	}

	for i := 0; i < 8; i++ {
		regs := a64RandRegs(r)
		in := regs
		var si linux.SignalInfo
		si.Signo = int32([]linux.Signal{linux.SIGSYS, linux.SIGSEGV}[r.IntN(2)])
		si.SetAddr(a64RandValue(r))
		inSigno := si.Signo
		patched := maybePatchSignalInfo(&regs, &si)
		setArchSpecificRegs(r.Uint64(), &regs)
		fmt.Fprintf(w, "patch %s %d %x %t %s %d %x\n", a64Regs(&in), inSigno, si.Addr(), patched, a64Regs(&regs), si.Signo, si.Addr())
	}

	for i := 0; i < 48; i++ {
		var esr uint64
		switch r.IntN(4) {
		case 0:
			esr = r.Uint64()
		default:
			ec := []uint64{0x20, 0x24, 0x21, 0x25, 0x15}[r.IntN(5)]
			esr = ec<<26 | uint64(r.Uint32())&0x3ffffff
		}
		at := sigErrorToAccessType(esr)
		fmt.Fprintf(w, "esr %x %t %t %t\n", esr, at.Read, at.Write, at.Execute)
	}

	for i := 0; i < 8; i++ {
		var ac arch.Context64
		tls := a64RandValue(r)
		ac.SetTLS(uintptr(tls))
		var ctx sysmsg.ThreadContext
		s := &subprocess{}
		s.restoreArchSpecificState(&ctx, &ac)
		back := a64RandValue(r)
		ctx.TLS = back
		s.retrieveArchSpecificState(&ctx, &ac)
		fmt.Fprintf(w, "tls %x %x %x\n", tls, back, uint64(ac.TLS()))
	}

	for i := 0; i < 24; i++ {
		t := &syscallThread{
			thread:        &thread{tgid: int32(r.Uint32()), tid: int32(r.Uint32()), initRegs: a64RandRegs(r)},
			stubAddr:      uintptr(a64RandValue(r)),
			sentryMessage: &syscallSentryMessage{state: r.Uint32()},
		}
		if r.IntN(4) == 0 {
			t.sentryMessage.state = 0xffffffff
		}
		notify := int32(r.IntN(8)) - 2
		t.seccompNotify.Store(notify)
		syscallStubMessageOff = []uintptr{1 << 12, 1 << 16}[r.IntN(2)]
		a64SetRegs, a64Calls = nil, nil
		t.detach()
		fmt.Fprintf(w, "detach %s %d %d %x %x %d %x %s %s\n", a64Regs(&t.thread.initRegs), t.thread.tgid, t.thread.tid,
			t.stubAddr, t.sentryMessage.state, notify, syscallStubMessageOff, a64Regs(&a64SetRegs[0]), strings.Join(a64Calls, ","))
	}

	for _, v := range []int64{0, -1, 1, 24000000, 1000000000, 54000000, -9223372036854775808} {
		a64CNTFRQ = v
		fmt.Fprintf(w, "freq %d %d\n", v, cputicksFreq())
	}

	vars := precompiledseccomp.Values{}
	vars.SetUint64(sysmsgThreadPriorityVarName, 1)
	vars.SetUint64(selfPIDVarName, 4242)
	rules := systrapSeccomp{}.SyscallFilters(vars)
	hot := systrapSeccomp{}.HottestSyscalls()
	fmt.Fprintf(w, "hot %v\n", hot)
	fmt.Fprintf(w, "rules %q\n", rules.String())
	fmt.Fprintf(w, "archrules %q\n", archSyscallFilters().String())
	b, err := a64Insns(rules, hot)
	if err != nil {
		panic(err)
	}
	// The program as the amd64 oracle builds it: the arm64 rules behind the
	// architecture check of the build host.
	fmt.Fprintf(w, "build %s\n", b)

	if err := w.Flush(); err != nil {
		panic(err)
	}
	f.Close()
}
