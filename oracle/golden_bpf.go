package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/seccomp"
)

func init() { registerGolden("bpf", goldenBpf) }

// goldenBpf writes the pkg/bpf vectors:
//
//	programs.txt   compile, optimize, exec, instrumented exec, and decode results
//	insns.txt      per-instruction predicates, String, Equal, and MayChangeLoad
//	builder.txt    ProgramBuilder scripts with their fragments and results
//	bytecode.txt   ParseBytecode results
//	bench_filter.bin, bench_inputs.bin   the seccomp filter that BenchmarkBpf runs
func goldenBpf(dir string) error {
	steps := []func(string) error{bpfGoldenPrograms, bpfGoldenInsns, bpfGoldenBuilder, bpfGoldenBytecode, bpfGoldenBench}
	for _, s := range steps {
		if err := s(dir); err != nil {
			return err
		}
	}
	return nil
}

// bpfHex encodes instructions as their raw little-endian bytecode, or "-".
func bpfHex(insns []bpf.Instruction) string {
	if len(insns) == 0 {
		return "-"
	}
	return hex.EncodeToString(bpf.ToBytecode(insns))
}

// bpfResult formats an Exec result as a decimal value or E<code>@<pc>.
func bpfResult(v uint32, err error) string {
	if err != nil {
		e := err.(bpf.Error)
		return fmt.Sprintf("E%d@%d", e.Code, e.PC)
	}
	return fmt.Sprint(v)
}

// bpfValidOps lists every opcode that Compile accepts.
var bpfValidOps = func() []uint16 {
	ops := []uint16{
		bpf.Ld | bpf.Imm | bpf.W, bpf.Ld | bpf.Abs | bpf.W, bpf.Ld | bpf.Abs | bpf.H, bpf.Ld | bpf.Abs | bpf.B,
		bpf.Ld | bpf.Ind | bpf.W, bpf.Ld | bpf.Ind | bpf.H, bpf.Ld | bpf.Ind | bpf.B, bpf.Ld | bpf.Mem | bpf.W,
		bpf.Ld | bpf.Len | bpf.W, bpf.Ldx | bpf.Imm | bpf.W, bpf.Ldx | bpf.Mem | bpf.W, bpf.Ldx | bpf.Len | bpf.W,
		bpf.Ldx | bpf.Msh | bpf.B, bpf.St, bpf.Stx, bpf.Alu | bpf.Neg,
		bpf.Jmp | bpf.Ja, bpf.Ret | bpf.K, bpf.Ret | bpf.A, bpf.Misc | bpf.Tax, bpf.Misc | bpf.Txa,
	}
	for _, op := range []uint16{bpf.Add, bpf.Sub, bpf.Mul, bpf.Div, bpf.Or, bpf.And, bpf.Lsh, bpf.Rsh, bpf.Mod, bpf.Xor} {
		ops = append(ops, bpf.Alu|op|bpf.K, bpf.Alu|op|bpf.X)
	}
	for _, op := range []uint16{bpf.Jeq, bpf.Jgt, bpf.Jge, bpf.Jset} {
		ops = append(ops, bpf.Jmp|op|bpf.K, bpf.Jmp|op|bpf.X)
	}
	return ops
}()

var bpfRetValues = []uint32{0, 1, uint32(linux.SECCOMP_RET_ALLOW), uint32(linux.SECCOMP_RET_ERRNO) | 1, uint32(linux.SECCOMP_RET_KILL_PROCESS), uint32(linux.SECCOMP_RET_TRAP)}

// bpfRandInsn returns a random instruction for position pc of an n-long
// program. Most instructions are valid; jumps stay in bounds.
func bpfRandInsn(r *rand.Rand, op uint16, pc, n int) bpf.Instruction {
	small := func(m int) uint32 { return uint32(r.IntN(m)) }
	var k uint32
	switch op & 0x07 {
	case bpf.Ld, bpf.Ldx:
		switch op & 0xe0 {
		case bpf.Abs, bpf.Ind, bpf.Msh:
			k = small(72)
			if r.IntN(20) == 0 {
				k = r.Uint32()
			}
		case bpf.Mem:
			k = small(16)
			if r.IntN(40) == 0 {
				k = 16 + small(4)
			}
		default:
			k = small(80)
			if r.IntN(3) == 0 {
				k = r.Uint32()
			}
		}
	case bpf.St, bpf.Stx:
		k = small(16)
		if r.IntN(40) == 0 {
			k = 16 + small(4)
		}
	case bpf.Alu:
		switch op & 0xf0 {
		case bpf.Lsh, bpf.Rsh:
			k = small(40)
		case bpf.Div, bpf.Mod:
			k = 1 + small(9)
			if r.IntN(40) == 0 {
				k = 0
			} else if r.IntN(5) == 0 {
				k = r.Uint32()
			}
		default:
			k = small(16)
			if r.IntN(2) == 0 {
				k = r.Uint32()
			}
		}
	case bpf.Jmp:
		room := n - pc - 1
		if room < 1 {
			room = 1
		}
		if op == bpf.Jmp|bpf.Ja {
			return bpf.Jump(op, small(room), 0, 0)
		}
		lim := min(room, 256)
		k = small(8)
		if r.IntN(3) == 0 {
			k = r.Uint32()
		}
		return bpf.Jump(op, k, uint8(r.IntN(lim)), uint8(r.IntN(lim)))
	case bpf.Ret:
		k = bpfRetValues[r.IntN(len(bpfRetValues))]
		if r.IntN(5) == 0 {
			k = r.Uint32()
		}
	}
	return bpf.Stmt(op, k)
}

// bpfRandProgram returns a valid program of n instructions.
func bpfRandProgram(r *rand.Rand, n int) []bpf.Instruction {
	insns := make([]bpf.Instruction, n)
	for pc := 0; pc < n-1; pc++ {
		op := bpfValidOps[r.IntN(len(bpfValidOps))]
		if pc == n-2 && op&0x07 == bpf.Jmp {
			op = bpf.Alu | bpf.Add | bpf.K
		}
		insns[pc] = bpfRandInsn(r, op, pc, n)
	}
	if r.IntN(3) == 0 {
		insns[n-1] = bpf.Stmt(bpf.Ret|bpf.A, 0)
	} else {
		insns[n-1] = bpfRandInsn(r, bpf.Ret|bpf.K, n-1, n)
	}
	return insns
}

// bpfTreeProgram returns a program shaped like a seccomp filter: loads, many
// conditional jumps into duplicated returns, jump chains, and redundant loads.
// It exercises every optimizer pass.
func bpfTreeProgram(r *rand.Rand, n int) []bpf.Instruction {
	insns := make([]bpf.Instruction, n)
	offsets := []uint32{0, 4, 8, 12, 16}
	rets := []uint32{uint32(linux.SECCOMP_RET_ALLOW), uint32(linux.SECCOMP_RET_ERRNO) | 1, uint32(linux.SECCOMP_RET_KILL_PROCESS)}
	for pc := 0; pc < n-1; pc++ {
		room := n - pc - 1
		c := r.IntN(100)
		switch {
		case room >= 2 && c < 35:
			ops := []uint16{bpf.Jeq, bpf.Jgt, bpf.Jge, bpf.Jset}
			op := bpf.Jmp | ops[r.IntN(len(ops))] | bpf.K
			if r.IntN(10) == 0 {
				op = bpf.Jmp | ops[r.IntN(len(ops))] | bpf.X
			}
			lim := min(room, 256)
			jt := uint8(r.IntN(min(lim, 6)))
			jf := uint8(r.IntN(lim))
			if r.IntN(8) == 0 {
				jf = jt
			}
			insns[pc] = bpf.Jump(op, uint32(r.IntN(400)), jt, jf)
		case room >= 2 && c < 50:
			k := uint32(r.IntN(min(room, 8)))
			if r.IntN(4) == 0 {
				k = uint32(r.IntN(room))
			}
			insns[pc] = bpf.Jump(bpf.Jmp|bpf.Ja, k, 0, 0)
		case c < 70:
			if r.IntN(4) == 0 {
				insns[pc] = bpf.Stmt(bpf.Ret|bpf.A, 0)
			} else {
				insns[pc] = bpf.Stmt(bpf.Ret|bpf.K, rets[r.IntN(len(rets))])
			}
		case c < 85:
			insns[pc] = bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, offsets[r.IntN(len(offsets))])
		case c < 90:
			insns[pc] = bpf.Stmt(bpf.Ld|bpf.Mem|bpf.W, uint32(r.IntN(3)))
		case c < 93:
			insns[pc] = bpf.Stmt(bpf.St, uint32(r.IntN(3)))
		case c < 95:
			insns[pc] = bpf.Stmt(bpf.Ldx|bpf.Imm|bpf.W, uint32(r.IntN(8)))
		case c < 97:
			insns[pc] = bpf.Stmt(bpf.Ld|bpf.Ind|bpf.W, uint32(r.IntN(12)))
		default:
			insns[pc] = bpf.Stmt(bpf.Alu|bpf.And|bpf.K, 0xff)
		}
	}
	insns[n-1] = bpf.Stmt(bpf.Ret|bpf.K, rets[r.IntN(len(rets))])
	return insns
}

// bpfMutate changes one field of a copy of insns, usually making it invalid.
func bpfMutate(r *rand.Rand, insns []bpf.Instruction) []bpf.Instruction {
	out := append([]bpf.Instruction(nil), insns...)
	pc := r.IntN(len(out))
	switch r.IntN(7) {
	case 0:
		out[pc].OpCode = uint16(r.IntN(256))
	case 1:
		out[pc].OpCode = uint16(r.Uint32())
	case 2:
		out[pc].OpCode ^= 1 << r.IntN(16)
	case 3:
		out[pc].K = r.Uint32()
	case 4:
		out[pc].K = uint32(r.IntN(len(out) + 3))
	case 5:
		out[pc].JumpIfTrue = uint8(r.IntN(256))
		out[pc].JumpIfFalse = uint8(r.IntN(len(out) + 2))
	default:
		out = out[:pc]
	}
	return out
}

// bpfSeccompRules returns realistic syscall rules modelled on the sentry filters.
func bpfSeccompRules(variant int) seccomp.SyscallRules {
	m := map[uintptr]seccomp.SyscallRule{
		0:   seccomp.MatchAll{}, // read
		1:   seccomp.MatchAll{}, // write
		3:   seccomp.MatchAll{}, // close
		7:   seccomp.MatchAll{}, // poll
		8:   seccomp.MatchAll{}, // lseek
		9:   seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.MaskedEqual(0x7, 0x3), seccomp.EqualTo(0x22)},
		10:  seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.LessThanOrEqual(7)},
		11:  seccomp.MatchAll{}, // munmap
		13:  seccomp.MatchAll{}, // rt_sigaction
		14:  seccomp.MatchAll{}, // rt_sigprocmask
		16:  seccomp.Or{seccomp.PerArg{seccomp.NonNegativeFD{}, seccomp.EqualTo(0x5401)}, seccomp.PerArg{seccomp.NonNegativeFD{}, seccomp.EqualTo(0x5413)}},
		17:  seccomp.MatchAll{}, // pread64
		18:  seccomp.MatchAll{}, // pwrite64
		19:  seccomp.MatchAll{}, // readv
		20:  seccomp.MatchAll{}, // writev
		24:  seccomp.MatchAll{}, // sched_yield
		28:  seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(4)},
		39:  seccomp.MatchAll{}, // getpid
		41:  seccomp.PerArg{seccomp.EqualTo(1), seccomp.BitsAllowlist(0x80800 | 1)},
		45:  seccomp.PerArg{seccomp.NonNegativeFD{}, seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(0x40)},
		46:  seccomp.PerArg{seccomp.NonNegativeFD{}, seccomp.AnyValue{}, seccomp.EqualTo(0x40)},
		47:  seccomp.PerArg{seccomp.NonNegativeFD{}, seccomp.AnyValue{}, seccomp.EqualTo(0x40)},
		56:  seccomp.PerArg{seccomp.EqualTo(0x50f00), seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.AnyValue{}},
		60:  seccomp.MatchAll{}, // exit
		72:  seccomp.Or{seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(1)}, seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(2)}, seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(3)}},
		186: seccomp.MatchAll{}, // gettid
		202: seccomp.Or{seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(0x80)}, seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(0x81)}, seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(0x89), seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(0), seccomp.EqualTo(0xffffffff)}},
		228: seccomp.MatchAll{}, // clock_gettime
		230: seccomp.PerArg{seccomp.GreaterThan(0), seccomp.NotEqual(1)},
		232: seccomp.MatchAll{}, // epoll_wait
		233: seccomp.PerArg{seccomp.AnyValue{}, seccomp.GreaterThanOrEqual(1), seccomp.AnyValue{}},
		257: seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.MaskedEqual(0x3, 0)},
		262: seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.EqualTo(0x1000)},
		281: seccomp.MatchAll{}, // epoll_pwait
		293: seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(0x80800)},
		318: seccomp.PerArg{seccomp.AnyValue{}, seccomp.AnyValue{}, seccomp.LessThan(2)},
	}
	if variant%2 == 1 {
		for _, s := range []uintptr{0, 1, 17, 18, 41, 230} {
			delete(m, s)
		}
	}
	return seccomp.MakeSyscallRules(m)
}

// bpfSeccompProgram builds a seccomp filter with the real pkg/seccomp code.
func bpfSeccompProgram(variant int, skipOpt bool) []bpf.Instruction {
	sets := []seccomp.RuleSet{{Rules: bpfSeccompRules(variant), Action: seccomp.Allow}}
	if variant >= 2 {
		deny := seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
			101: seccomp.MatchAll{},
			62:  seccomp.PerArg{seccomp.AnyValue{}, seccomp.EqualTo(9)},
		})
		sets = append([]seccomp.RuleSet{{Rules: deny, Action: seccomp.ReturnError.Code(1)}}, sets...)
	}
	if variant == 3 {
		sets = append(sets, seccomp.RuleSet{
			Rules:    seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{201: seccomp.MatchAll{}, 96: seccomp.MatchAll{}}),
			Action:   seccomp.Allow,
			Vsyscall: true,
		})
	}
	opts := seccomp.ProgramOptions{
		DefaultAction:     seccomp.ReturnError.Code(38),
		BadArchAction:     seccomp.KillProcess,
		SkipOptimizations: skipOpt,
	}
	if variant == 1 {
		opts.HotSyscalls = []uintptr{202, 0, 1, 232}
	}
	insns, _, err := (&seccomp.Program{RuleSets: sets, Options: opts}).Build()
	if err != nil {
		panic(err)
	}
	return insns
}

// bpfSeccompData returns deterministic seccomp_data inputs that hit allowed,
// denied, and argument-checked paths of bpfSeccompProgram.
func bpfSeccompData(n int, seed uint64) []linux.SeccompData {
	r := rand.New(rand.NewPCG(seed, seed+1))
	sysnos := []int32{0, 1, 3, 9, 10, 16, 28, 41, 45, 56, 62, 72, 96, 101, 186, 201, 202, 228, 230, 233, 257, 262, 293, 318, 400, -1}
	args := []uint64{0, 1, 2, 3, 4, 7, 8, 9, 0x22, 0x40, 0x80, 0x81, 0x89, 0x1000, 0x5401, 0x5413, 0x50f00, 0x80800, 0xffffffff, 0xffffffff00000001, 1 << 63}
	out := make([]linux.SeccompData, n)
	for i := range out {
		d := &out[i]
		d.Nr = sysnos[r.IntN(len(sysnos))]
		d.Arch = linux.AUDIT_ARCH_X86_64
		if r.IntN(12) == 0 {
			d.Arch = linux.AUDIT_ARCH_AARCH64
		}
		d.InstructionPointer = r.Uint64()
		if r.IntN(4) == 0 {
			d.InstructionPointer = 0xffffffffff600000 + uint64(r.IntN(3))*0x400
		}
		for j := range d.Args {
			d.Args[j] = args[r.IntN(len(args))]
		}
	}
	return out
}

func bpfSeccompBytes(d linux.SeccompData) []byte {
	b := make([]byte, d.SizeBytes())
	d.MarshalUnsafe(b)
	return b
}

// bpfGoldenPrograms writes programs.txt:
//
//	in <idx> <hex>                      input table (hex "-" is empty)
//	p <name> <hex>                      a program
//	c <opt> ok [<hex>] | c <opt> err <msg>   Compile(insns, opt); hex is the optimized program
//	e <in> <big> <little> <native> <optimized-native>   Exec results
//	m <in> <result> <ExecutionMetrics.String()>          InstrumentedExec[NativeEndian]
//	d <line>                            DecodeProgram output, one line each
//	x <code> <pc> <Error()>             Error strings
func bpfGoldenPrograms(dir string) error {
	r := rand.New(rand.NewPCG(31, 32))
	var inputs [][]byte
	for i, n := range []int{0, 1, 4, 7, 16, 33, 64, 70} {
		inputs = append(inputs, patternBytes(n, uint64(100+i)))
	}
	randInputs := len(inputs)
	for _, d := range bpfSeccompData(24, 77) {
		inputs = append(inputs, bpfSeccompBytes(d))
	}

	type prog struct {
		name   string
		insns  []bpf.Instruction
		inputs []int
	}
	var progs []prog
	randIdx := make([]int, randInputs)
	for i := range randIdx {
		randIdx[i] = i
	}
	secIdx := make([]int, len(inputs)-randInputs)
	for i := range secIdx {
		secIdx[i] = randInputs + i
	}
	S := bpf.Stmt
	J := bpf.Jump
	const (
		ldImm  = bpf.Ld | bpf.Imm | bpf.W
		ldxImm = bpf.Ldx | bpf.Imm | bpf.W
		retA   = bpf.Ret | bpf.A
		retK   = bpf.Ret | bpf.K
	)
	hand := [][]bpf.Instruction{
		{S(bpf.Ld|bpf.Abs|bpf.W, 0), S(retA, 0)},
		{S(bpf.Ld|bpf.Abs|bpf.H, 3), S(retA, 0)},
		{S(bpf.Ld|bpf.Abs|bpf.B, 6), S(retA, 0)},
		{S(ldImm, 1), S(bpf.Alu|bpf.Lsh|bpf.K, 31), S(retA, 0)},
		{S(ldImm, 1), S(bpf.Alu|bpf.Lsh|bpf.K, 32), S(retA, 0)},
		{S(ldImm, 1), S(bpf.Alu|bpf.Lsh|bpf.K, 33), S(retA, 0)},
		{S(ldImm, 0xffffffff), S(bpf.Alu|bpf.Rsh|bpf.K, 32), S(retA, 0)},
		{S(ldImm, 0xffffffff), S(bpf.Alu|bpf.Rsh|bpf.K, 0xffffffff), S(retA, 0)},
		{S(ldxImm, 32), S(ldImm, 0xffffffff), S(bpf.Alu|bpf.Lsh|bpf.X, 0), S(retA, 0)},
		{S(ldxImm, 31), S(ldImm, 0xffffffff), S(bpf.Alu|bpf.Rsh|bpf.X, 0), S(retA, 0)},
		{S(ldxImm, 64), S(ldImm, 0xffffffff), S(bpf.Alu|bpf.Rsh|bpf.X, 0), S(retA, 0)},
		{S(ldxImm, 0), S(ldImm, 5), S(bpf.Alu|bpf.Div|bpf.X, 0), S(retA, 0)},
		{S(ldxImm, 0), S(ldImm, 5), S(bpf.Alu|bpf.Mod|bpf.X, 0), S(retA, 0)},
		{S(ldxImm, 3), S(ldImm, 17), S(bpf.Alu|bpf.Mod|bpf.X, 0), S(retA, 0)},
		{S(ldImm, 5), S(bpf.Alu|bpf.Div|bpf.K, 0), S(retA, 0)},
		{S(ldImm, 5), S(bpf.Alu|bpf.Mod|bpf.K, 0), S(retA, 0)},
		{S(ldImm, 5), S(bpf.Alu|bpf.Neg, 0), S(retA, 0)},
		{S(ldImm, 0x80000000), S(bpf.Alu|bpf.Neg, 0), S(retA, 0)},
		{S(ldImm, 5), S(bpf.Alu|bpf.Neg|bpf.X, 0), S(retA, 0)},
		{S(ldxImm, 0xffffffff), S(bpf.Ld|bpf.Ind|bpf.W, 2), S(retA, 0)},
		{S(ldxImm, 0xfffffffe), S(bpf.Ld|bpf.Ind|bpf.H, 0xffffffff), S(retA, 0)},
		{S(ldxImm, 3), S(bpf.Ld|bpf.Ind|bpf.B, 0xfffffffd), S(retA, 0)},
		{S(bpf.Ldx|bpf.Msh|bpf.B, 0), S(bpf.Misc|bpf.Txa, 0), S(retA, 0)},
		{S(bpf.Ld|bpf.Len|bpf.W, 0), S(retA, 0)},
		{S(bpf.Ldx|bpf.Len|bpf.W, 0), S(bpf.Misc|bpf.Txa, 0), S(retA, 0)},
		{S(ldImm, 7), S(bpf.St, 15), S(bpf.Ldx|bpf.Mem|bpf.W, 15), S(bpf.Misc|bpf.Txa, 0), S(retA, 0)},
		{S(ldxImm, 9), S(bpf.Stx, 0), S(bpf.Ld|bpf.Mem|bpf.W, 0), S(retA, 0)},
		{S(bpf.Ld|bpf.Mem|bpf.W, 3), S(retA, 0)},
		{S(bpf.Ld|bpf.Mem|bpf.W, 16), S(retA, 0)},
		{S(bpf.Ldx|bpf.Mem|bpf.W, 16), S(retA, 0)},
		{S(bpf.St, 16), S(retA, 0)},
		{S(bpf.Stx|0x08, 1), S(retA, 0)},
		{J(bpf.Jmp|bpf.Ja, 1, 0, 0), S(retK, 1), S(retK, 2)},
		{J(bpf.Jmp|bpf.Ja, 2, 0, 0), S(retK, 1), S(retK, 2)},
		{J(bpf.Jmp|bpf.Ja, 0xffffffff, 0, 0), S(retK, 1)},
		{J(bpf.Jmp|bpf.Ja|bpf.X, 0, 0, 0), S(retK, 1)},
		{J(bpf.Jmp|bpf.Jeq|bpf.K, 0, 2, 0), S(retK, 1), S(retK, 2)},
		{J(bpf.Jmp|bpf.Jeq|bpf.K, 0, 0, 2), S(retK, 1), S(retK, 2)},
		{J(bpf.Jmp|0x50, 0, 0, 0), S(retK, 1)},
		{S(ldImm, 0)},
		{S(bpf.Ret|bpf.X, 0)},
		{S(bpf.Ret|bpf.X, 0), S(retA, 0)},
		{S(bpf.Ret|0x20, 0), S(retA, 0)},
		{S(0x100|retK, 0), S(retA, 0)},
		{S(0x100|retK, 0)},
		{S(bpf.Ld|bpf.Imm|bpf.H, 0), S(retA, 0)},
		{S(bpf.Ld|bpf.Msh|bpf.W, 0), S(retA, 0)},
		{S(bpf.Ld|0x18, 0), S(retA, 0)},
		{S(bpf.Ldx|bpf.Abs|bpf.W, 0), S(retA, 0)},
		{S(bpf.Ldx|bpf.Imm|bpf.H, 0), S(retA, 0)},
		{S(bpf.Ldx|bpf.Abs|bpf.B, 0), S(retA, 0)},
		{S(bpf.Alu|0xb0, 0), S(retA, 0)},
		{S(bpf.Misc|0x08, 0), S(retA, 0)},
		{S(bpf.Misc|bpf.Tax, 0), S(bpf.Misc|bpf.Txa, 0), S(retA, 0)},
		{S(ldImm, 0x12345678), J(bpf.Jmp|bpf.Jset|bpf.K, 0x8, 0, 1), S(retK, 1), S(retK, 2)},
		{S(ldImm, 6), S(ldxImm, 6), J(bpf.Jmp|bpf.Jge|bpf.X, 0, 0, 1), S(retK, 1), S(retK, 2)},
		{S(ldImm, 6), S(ldxImm, 6), J(bpf.Jmp|bpf.Jgt|bpf.X, 0, 0, 1), S(retK, 1), S(retK, 2)},
		// Optimizer: jump chains, jumps to returns, redundant loads.
		{S(bpf.Ld|bpf.Abs|bpf.W, 0), J(bpf.Jmp|bpf.Ja, 0, 0, 0), S(bpf.Ld|bpf.Abs|bpf.W, 0), J(bpf.Jmp|bpf.Jeq|bpf.K, 0, 1, 0), J(bpf.Jmp|bpf.Ja, 1, 0, 0), S(retK, 1), S(retK, 2)},
		{J(bpf.Jmp|bpf.Ja, 1, 0, 0), S(retK, 9), J(bpf.Jmp|bpf.Ja, 1, 0, 0), S(retK, 8), S(retK, 1)},
		{S(bpf.Ld|bpf.Abs|bpf.W, 0), J(bpf.Jmp|bpf.Jeq|bpf.K, 1, 0, 1), S(retK, 7), J(bpf.Jmp|bpf.Jeq|bpf.K, 2, 0, 1), S(retK, 7), S(retK, 8)},
	}
	for i, h := range hand {
		progs = append(progs, prog{fmt.Sprintf("hand%d", i), h, randIdx})
	}
	for i := 0; i < 600; i++ {
		n := 1 + r.IntN(24)
		if i%10 == 0 {
			n = 30 + r.IntN(100)
		}
		progs = append(progs, prog{fmt.Sprintf("rand%d", i), bpfRandProgram(r, n), randIdx})
	}
	for i := 0; i < 400; i++ {
		n := 2 + r.IntN(40)
		if i%8 == 0 {
			n = 100 + r.IntN(700)
		}
		progs = append(progs, prog{fmt.Sprintf("tree%d", i), bpfTreeProgram(r, n), randIdx})
	}
	for i := 0; i < 400; i++ {
		base := bpfRandProgram(r, 1+r.IntN(12))
		if i%2 == 0 {
			base = bpfTreeProgram(r, 2+r.IntN(20))
		}
		progs = append(progs, prog{fmt.Sprintf("mut%d", i), bpfMutate(r, base), randIdx})
	}
	for v := 0; v < 4; v++ {
		for _, skip := range []bool{true, false} {
			progs = append(progs, prog{fmt.Sprintf("seccomp%d-%t", v, skip), bpfSeccompProgram(v, skip), secIdx})
		}
	}

	return createText(filepath.Join(dir, "programs.txt"), func(w *bufio.Writer) {
		for code := -1; code <= 8; code++ {
			fmt.Fprintf(w, "x %d %d %s\n", code, code*3, bpf.Error{Code: code, PC: code * 3}.Error())
		}
		for i, in := range inputs {
			h := hex.EncodeToString(in)
			if h == "" {
				h = "-"
			}
			fmt.Fprintf(w, "in %d %s\n", i, h)
		}
		for pi, p := range progs {
			fmt.Fprintf(w, "p %s %s\n", p.name, bpfHex(p.insns))
			plain, err := bpf.Compile(append([]bpf.Instruction(nil), p.insns...), false)
			if err != nil {
				fmt.Fprintf(w, "c 0 err %v\n", err)
			} else {
				fmt.Fprintf(w, "c 0 ok\n")
			}
			opt, err1 := bpf.Compile(append([]bpf.Instruction(nil), p.insns...), true)
			if err1 != nil {
				fmt.Fprintf(w, "c 1 err %v\n", err1)
				continue
			}
			// Compile(insns, true) wraps Optimize(insns); Program hides its slice.
			optInsns := bpf.Optimize(append([]bpf.Instruction(nil), p.insns...))
			if opt.Length() != len(optInsns) {
				panic("bpf: Optimize and Compile disagree")
			}
			fmt.Fprintf(w, "c 1 ok %s\n", bpfHex(optInsns))
			for _, ii := range p.inputs {
				in := bpf.Input(inputs[ii])
				fmt.Fprintf(w, "e %d %s %s %s %s\n", ii,
					bpfResult(bpf.Exec[bpf.BigEndian](plain, in)),
					bpfResult(bpf.Exec[bpf.LittleEndian](plain, in)),
					bpfResult(bpf.Exec[bpf.NativeEndian](plain, in)),
					bpfResult(bpf.Exec[bpf.NativeEndian](opt, in)))
			}
			for j := 0; j < 3; j++ {
				ii := p.inputs[(pi+j*5)%len(p.inputs)]
				metrics, err := bpf.InstrumentedExec[bpf.NativeEndian](plain, bpf.Input(inputs[ii]))
				fmt.Fprintf(w, "m %d %s %s\n", ii, bpfResult(metrics.ReturnValue, err), metrics.String())
			}
			if pi < 200 || strings.HasPrefix(p.name, "seccomp") {
				text, err := bpf.DecodeProgram(plain)
				if err != nil {
					panic(err)
				}
				for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
					fmt.Fprintf(w, "d %s\n", line)
				}
			}
		}
	})
}

func bpfBit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func bpfInsnHex(ins bpf.Instruction) string {
	return hex.EncodeToString(bpf.ToBytecode([]bpf.Instruction{ins}))
}

// bpfGoldenInsns writes insns.txt:
//
//	s <hex> <ret><jump><cond><uncond><modA><modX> <offsets> <String()>
//	q <hexA> <hexB> <A.Equal(B)> <A.MayChangeLoad(B)>
//	D <hex,hex,...> ok <lines joined by |> | D <hex,...> err <msg>
func bpfGoldenInsns(dir string) error {
	r := rand.New(rand.NewPCG(41, 42))
	var insns []bpf.Instruction
	for op := 0; op < 0x200; op++ {
		insns = append(insns, bpf.Jump(uint16(op), 5, 3, 7))
		insns = append(insns, bpf.Jump(uint16(op), r.Uint32(), uint8(r.IntN(256)), uint8(r.IntN(256))))
	}
	for i := 0; i < 200; i++ {
		insns = append(insns, bpf.Jump(uint16(r.Uint32()), r.Uint32(), uint8(r.IntN(256)), uint8(r.IntN(256))))
	}
	return createText(filepath.Join(dir, "insns.txt"), func(w *bufio.Writer) {
		for _, ins := range insns {
			var offs []string
			for _, o := range ins.JumpOffsets() {
				offs = append(offs, fmt.Sprintf("%d:%d", o.Type, o.Offset))
			}
			if offs == nil {
				offs = []string{"-"}
			}
			fmt.Fprintf(w, "s %s %s%s%s%s%s%s %s %s\n", bpfInsnHex(ins),
				bpfBit(ins.IsReturn()), bpfBit(ins.IsJump()), bpfBit(ins.IsConditionalJump()), bpfBit(ins.IsUnconditionalJump()),
				bpfBit(ins.ModifiesRegisterA()), bpfBit(ins.ModifiesRegisterX()), strings.Join(offs, ","), ins.String())
		}
		for i := 0; i < 3000; i++ {
			a := bpfValidOps[r.IntN(len(bpfValidOps))]
			b := a
			switch r.IntN(4) {
			case 0:
				b = bpfValidOps[r.IntN(len(bpfValidOps))]
			case 1:
				b = uint16(r.IntN(256))
			}
			pick := func() uint32 {
				if r.IntN(2) == 0 {
					return uint32(r.IntN(3))
				}
				return r.Uint32()
			}
			ia := bpf.Jump(a, pick(), uint8(r.IntN(3)), uint8(r.IntN(3)))
			ib := bpf.Jump(b, pick(), uint8(r.IntN(3)), uint8(r.IntN(3)))
			if r.IntN(5) == 0 {
				ib = ia
			}
			fmt.Fprintf(w, "q %s %s %s %s\n", bpfInsnHex(ia), bpfInsnHex(ib), bpfBit(ia.Equal(ib)), bpfBit(ia.MayChangeLoad(ib)))
		}
		for i := 0; i < 300; i++ {
			n := r.IntN(6)
			var list []bpf.Instruction
			var hs []string
			for j := 0; j < n; j++ {
				op := bpfValidOps[r.IntN(len(bpfValidOps))]
				if r.IntN(6) == 0 {
					op = uint16(r.IntN(256))
				}
				ins := bpf.Jump(op, r.Uint32()%100, uint8(r.IntN(256)), uint8(r.IntN(256)))
				list = append(list, ins)
				hs = append(hs, bpfInsnHex(ins))
			}
			if hs == nil {
				hs = []string{"-"}
			}
			text, err := bpf.DecodeInstructions(list)
			if err != nil {
				fmt.Fprintf(w, "D %s err %v\n", strings.Join(hs, ","), err)
			} else {
				fmt.Fprintf(w, "D %s ok %s\n", strings.Join(hs, ","), strings.ReplaceAll(text, "\n", "|"))
			}
		}
	})
}

// bpfBuilderOp is one ProgramBuilder call in a golden script.
type bpfBuilderOp struct {
	kind   byte // s j D T F J l r f R (R repeats a load id times)
	code   uint16
	k      uint32
	jt, jf uint8
	l1, l2 string
	id     int
}

// bpfRunBuilder replays ops on a fresh ProgramBuilder and returns the
// golden lines: each op, with its result where it has one, then "i".
func bpfRunBuilder(ops []bpfBuilderOp) []string {
	b := bpf.NewProgramBuilder()
	var out []string
	recs := map[int]func() bpf.ProgramFragment{}
	for _, op := range ops {
		switch op.kind {
		case 's':
			b.AddStmt(op.code, op.k)
			out = append(out, fmt.Sprintf("s %d %d", op.code, op.k))
		case 'j':
			b.AddJump(op.code, op.k, op.jt, op.jf)
			out = append(out, fmt.Sprintf("j %d %d %d %d", op.code, op.k, op.jt, op.jf))
		case 'D':
			b.AddDirectJumpLabel(op.l1)
			out = append(out, fmt.Sprintf("D %s", op.l1))
		case 'T':
			b.AddJumpTrueLabel(op.code, op.k, op.l1, op.jf)
			out = append(out, fmt.Sprintf("T %d %d %s %d", op.code, op.k, op.l1, op.jf))
		case 'F':
			b.AddJumpFalseLabel(op.code, op.k, op.jt, op.l1)
			out = append(out, fmt.Sprintf("F %d %d %d %s", op.code, op.k, op.jt, op.l1))
		case 'J':
			b.AddJumpLabels(op.code, op.k, op.l1, op.l2)
			out = append(out, fmt.Sprintf("J %d %d %s %s", op.code, op.k, op.l1, op.l2))
		case 'R':
			for i := 0; i < op.id; i++ {
				b.AddStmt(bpf.Ld|bpf.Abs|bpf.W, 4)
			}
			out = append(out, fmt.Sprintf("R %d", op.id))
		case 'l':
			if err := b.AddLabel(op.l1); err != nil {
				out = append(out, fmt.Sprintf("l %s err %v", op.l1, err))
			} else {
				out = append(out, fmt.Sprintf("l %s ok", op.l1))
			}
		case 'r':
			recs[op.id] = b.Record()
			out = append(out, fmt.Sprintf("r %d", op.id))
		case 'f':
			f := recs[op.id]()
			o := f.Outcomes()
			out = append(out, fmt.Sprintf("f %d %s|%s|%s|%s", op.id, f, o, bpfBit(o.MayReturn()), bpfBit(f.MayModifyRegisterA())))
		}
	}
	insns, err := b.Instructions()
	if err != nil {
		out = append(out, fmt.Sprintf("i err %v", err))
	} else {
		out = append(out, fmt.Sprintf("i ok %s", bpfHex(insns)))
	}
	return out
}

// bpfGenBuilder returns a random script. Go resolves labels in map order,
// so a script carries at most one faulty label; the reported error is then
// independent of that order. fault selects the injected error, if any.
func bpfGenBuilder(r *rand.Rand) []bpfBuilderOp {
	var ops []bpfBuilderOp
	names := []string{"a", "b", "c", "d", "e", `q"t`, `s\l`}
	placed := map[string]bool{}
	referenced := map[string]bool{}
	var order []string
	recs := 0
	fault := r.IntN(10) // 0: unset label, 1: too far, 2: unusable label, 3: backward, 4: beyond end
	faultLabel := names[r.IntN(len(names))]
	steps := 3 + r.IntN(30)
	condOps := []uint16{bpf.Jmp | bpf.Jeq | bpf.K, bpf.Jmp | bpf.Jgt | bpf.K, bpf.Jmp | bpf.Jset | bpf.X}
	pickLabel := func() string {
		for tries := 0; tries < 10; tries++ {
			l := names[r.IntN(len(names))]
			if !placed[l] {
				if !referenced[l] {
					order = append(order, l)
				}
				referenced[l] = true
				return l
			}
		}
		return ""
	}
	for s := 0; s < steps; s++ {
		c := r.IntN(100)
		switch {
		case c < 25:
			op := bpfValidOps[r.IntN(len(bpfValidOps))]
			if op&0x07 == bpf.Jmp {
				op = bpf.Ld | bpf.Abs | bpf.W
			}
			ops = append(ops, bpfBuilderOp{kind: 's', code: op, k: uint32(r.IntN(64))})
		case c < 32:
			ops = append(ops, bpfBuilderOp{kind: 'j', code: condOps[r.IntN(3)], k: uint32(r.IntN(9)), jt: uint8(r.IntN(3)), jf: uint8(r.IntN(3))})
		case c < 55:
			l1 := pickLabel()
			if l1 == "" {
				continue
			}
			code := condOps[r.IntN(3)]
			switch r.IntN(4) {
			case 0:
				ops = append(ops, bpfBuilderOp{kind: 'D', l1: l1})
			case 1:
				ops = append(ops, bpfBuilderOp{kind: 'T', code: code, k: uint32(r.IntN(9)), l1: l1, jf: uint8(r.IntN(2))})
			case 2:
				ops = append(ops, bpfBuilderOp{kind: 'F', code: code, k: uint32(r.IntN(9)), jt: uint8(r.IntN(2)), l1: l1})
			default:
				l2 := pickLabel()
				if l2 == "" {
					l2 = l1
				}
				ops = append(ops, bpfBuilderOp{kind: 'J', code: code, k: uint32(r.IntN(9)), l1: l1, l2: l2})
			}
		case c < 65:
			l := names[r.IntN(len(names))]
			if !referenced[l] {
				// Placing an unreferenced label marks it unusable. pickLabel
				// skips placed labels, so no later jump refers to it.
				placed[l] = true
				ops = append(ops, bpfBuilderOp{kind: 'l', l1: l})
				if r.IntN(3) == 0 {
					ops = append(ops, bpfBuilderOp{kind: 'l', l1: l})
				}
				continue
			}
			if !placed[l] && (fault != 0 || l != faultLabel) {
				placed[l] = true
				ops = append(ops, bpfBuilderOp{kind: 'l', l1: l})
				if r.IntN(4) == 0 {
					ops = append(ops, bpfBuilderOp{kind: 'l', l1: l})
				}
			}
		case c < 80:
			ops = append(ops, bpfBuilderOp{kind: 's', code: bpf.Ret | bpf.K, k: bpfRetValues[r.IntN(len(bpfRetValues))]})
		case c < 85:
			ops = append(ops, bpfBuilderOp{kind: 's', code: bpf.Ret | bpf.A})
		case c < 92:
			ops = append(ops, bpfBuilderOp{kind: 'r', id: recs})
			recs++
		default:
			if recs > 0 {
				ops = append(ops, bpfBuilderOp{kind: 'f', id: r.IntN(recs)})
			}
		}
	}
	switch fault {
	case 1:
		// Jump too far: a conditional label jump over 255 or more
		// instructions. Place other pending labels first so that only this
		// label can fail.
		for _, l := range order {
			if !placed[l] {
				ops = append(ops, bpfBuilderOp{kind: 'l', l1: l})
				placed[l] = true
			}
		}
		if l := pickLabel(); l != "" {
			ops = append(ops, bpfBuilderOp{kind: 'T', code: bpf.Jmp | bpf.Jeq | bpf.K, l1: l})
			ops = append(ops, bpfBuilderOp{kind: 'R', id: 255 + r.IntN(3)})
		}
	case 2:
		// Backward reference: place a fresh label, then jump to it.
		ops = append(ops, bpfBuilderOp{kind: 'l', l1: "u"}, bpfBuilderOp{kind: 's', code: bpf.Ret | bpf.K}, bpfBuilderOp{kind: 'D', l1: "u"})
	case 3:
		// Backward jump: reference a label again after placing it.
		for _, l := range order {
			if !placed[l] {
				ops = append(ops, bpfBuilderOp{kind: 'l', l1: l})
				placed[l] = true
				ops = append(ops, bpfBuilderOp{kind: 's', code: bpf.Ret | bpf.K})
				ops = append(ops, bpfBuilderOp{kind: 'D', l1: l})
				break
			}
		}
	}
	if recs > 0 {
		ops = append(ops, bpfBuilderOp{kind: 'f', id: 0})
	}
	for _, l := range order {
		if placed[l] || (fault == 0 && l == faultLabel) {
			continue
		}
		ops = append(ops, bpfBuilderOp{kind: 'l', l1: l})
		placed[l] = true
	}
	if fault != 4 {
		ops = append(ops, bpfBuilderOp{kind: 's', code: bpf.Ret | bpf.K, k: 0})
	}
	if recs > 0 {
		ops = append(ops, bpfBuilderOp{kind: 'f', id: recs - 1})
	}
	return ops
}

// bpfGoldenBuilder writes builder.txt: one script per block, starting with
// "b", with each op line (and result) in order, ending with the "i" line.
func bpfGoldenBuilder(dir string) error {
	r := rand.New(rand.NewPCG(51, 52))
	return createText(filepath.Join(dir, "builder.txt"), func(w *bufio.Writer) {
		for i := 0; i < 1000; i++ {
			ops := bpfGenBuilder(r)
			lines := bpfRunBuilder(ops)
			// Label resolution runs in map order; rerun to prove it does not matter.
			for rerun := 0; rerun < 8; rerun++ {
				if again := bpfRunBuilder(ops); strings.Join(again, "\n") != strings.Join(lines, "\n") {
					panic(fmt.Sprintf("bpf builder script %d depends on map order", i))
				}
			}
			fmt.Fprintln(w, "b")
			for _, l := range lines {
				fmt.Fprintln(w, l)
			}
		}
	})
}

// bpfGoldenBytecode writes bytecode.txt: <hex> ok <hex> | <hex> err <msg> | <hex> panic.
func bpfGoldenBytecode(dir string) error {
	r := rand.New(rand.NewPCG(61, 62))
	cases := [][]byte{nil, make([]byte, 7), make([]byte, 9)}
	for i := 0; i < 200; i++ {
		p := bpfRandProgram(r, 1+r.IntN(8))
		if i%3 == 0 {
			p = bpfMutate(r, p)
		}
		var b []byte
		if len(p) > 0 {
			b = append(b, bpf.ToBytecode(p)...)
		}
		if i%11 == 0 {
			b = append(b, byte(i))
		}
		cases = append(cases, b)
	}
	return createText(filepath.Join(dir, "bytecode.txt"), func(w *bufio.Writer) {
		for _, c := range cases {
			h := hex.EncodeToString(c)
			if h == "" {
				h = "-"
			}
			func() {
				defer func() {
					if p := recover(); p != nil {
						fmt.Fprintf(w, "%s panic\n", h)
					}
				}()
				insns, err := bpf.ParseBytecode(c)
				if err != nil {
					fmt.Fprintf(w, "%s err %v\n", h, err)
					return
				}
				fmt.Fprintf(w, "%s ok %s\n", h, bpfHex(insns))
			}()
		}
	})
}

// bpfBenchFilter is the optimized seccomp filter that BenchmarkBpf runs.
func bpfBenchFilter() []bpf.Instruction { return bpfSeccompProgram(2, false) }

// bpfBenchRawFilter is the same filter before BPF optimization.
func bpfBenchRawFilter() []bpf.Instruction { return bpfSeccompProgram(2, true) }

// bpfBenchInputs returns the 16 seccomp_data inputs of BenchmarkBpf.
func bpfBenchInputs() [][]byte {
	var out [][]byte
	for _, d := range bpfSeccompData(16, 99) {
		out = append(out, bpfSeccompBytes(d))
	}
	return out
}

// bpfGoldenBench writes bench_filter.bin, bench_raw_filter.bin, and bench_inputs.bin.
func bpfGoldenBench(dir string) error {
	if err := os.WriteFile(filepath.Join(dir, "bench_filter.bin"), bpf.ToBytecode(bpfBenchFilter()), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "bench_raw_filter.bin"), bpf.ToBytecode(bpfBenchRawFilter()), 0o644); err != nil {
		return err
	}
	var all []byte
	for _, in := range bpfBenchInputs() {
		all = append(all, in...)
	}
	return os.WriteFile(filepath.Join(dir, "bench_inputs.bin"), all, 0o644)
}
