//go:build ignore

// This file is not part of the oracle build. oracle/golden_ociseccomp.go
// copies it next to the sources of .references/runsc/specutils/seccomp into
// a temporary main package, so it reaches convertAction, convertRules, and
// syscallActions.
//
// Each case prints the profile JSON, then the converted rules in the rule
// text format of oracle/golden_seccomp.go, the per-syscall actions, and the
// built filter: its String() text and the raw BPF instructions.

package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"sort"
	"strings"
	"unsafe"

	cseccomp "github.com/containerd/containerd/v2/contrib/seccomp"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/seccomp"
)

var out *bufio.Writer

func p(format string, args ...any) {
	fmt.Fprintf(out, format, args...)
	out.WriteByte('\n')
}

func matcherText(m seccomp.ValueMatcher) string {
	switch v := m.(type) {
	case nil:
		return "_"
	case seccomp.AnyValue:
		return "*"
	case seccomp.EqualTo:
		return fmt.Sprintf("eq%x", uint64(v))
	case seccomp.NotEqual:
		return fmt.Sprintf("ne%x", uint64(v))
	case seccomp.GreaterThan:
		return fmt.Sprintf("gt%x", uint64(v))
	case seccomp.GreaterThanOrEqual:
		return fmt.Sprintf("ge%x", uint64(v))
	case seccomp.LessThan:
		return fmt.Sprintf("lt%x", uint64(v))
	case seccomp.LessThanOrEqual:
		return fmt.Sprintf("le%x", uint64(v))
	}
	rv := reflect.ValueOf(m)
	if rv.Type().Name() == "maskedEqual" {
		return fmt.Sprintf("me%x/%x", rv.FieldByName("mask").Uint(), rv.FieldByName("value").Uint())
	}
	panic(fmt.Sprintf("unknown matcher %T", m))
}

func ruleText(r seccomp.SyscallRule) string {
	switch v := r.(type) {
	case seccomp.MatchAll:
		return "A"
	case seccomp.PerArg:
		parts := make([]string, len(v))
		for i, m := range v {
			parts[i] = matcherText(m)
		}
		return "P(" + strings.Join(parts, ",") + ")"
	case seccomp.Or:
		parts := make([]string, len(v))
		for i, sub := range v {
			parts[i] = ruleText(sub)
		}
		return "O(" + strings.Join(parts, ",") + ")"
	case seccomp.And:
		parts := make([]string, len(v))
		for i, sub := range v {
			parts[i] = ruleText(sub)
		}
		return "N(" + strings.Join(parts, ",") + ")"
	}
	panic(fmt.Sprintf("unknown rule %T", r))
}

func actionText(a seccomp.Action) string {
	if a == seccomp.Default {
		return "-"
	}
	return string(a)
}

// programInstructions reads the unexported program of a kernel.SyscallFilter.
func programInstructions(filter any) []bpf.Instruction {
	v := reflect.ValueOf(filter).Elem()
	f := v.FieldByName("program")
	pv := reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
	ins := pv.FieldByName("instructions")
	return reflect.NewAt(ins.Type(), unsafe.Pointer(ins.UnsafeAddr())).Elem().Interface().([]bpf.Instruction)
}

func emitCase(name string, s *specs.LinuxSeccomp) {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	p("case %s", name)
	p("json %s", b)
	def, defErr := convertAction(s.DefaultAction, s.DefaultErrnoRet)
	if err := defErr; err != nil {
		p("default err %v", err)
	} else {
		p("default %s", actionText(def))
	}
	rules, err := convertRules(s)
	if err != nil {
		p("rules err %v", err)
	} else {
		for _, r := range rules {
			sysnos := make([]string, len(r.sysnos))
			for i, n := range r.sysnos {
				sysnos[i] = fmt.Sprint(n)
			}
			sl := strings.Join(sysnos, ",")
			if sl == "" {
				sl = "-"
			}
			p("rule %s %s %s", actionText(r.action), sl, ruleText(r.rule))
		}
		if defErr == nil {
			defBPF := def.BPF(linux.SECCOMP_RET_KILL_PROCESS)
			acts := syscallActions(rules, defBPF)
			keys := make([]uintptr, 0, len(acts))
			for k := range acts {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
			var sb strings.Builder
			for _, k := range keys {
				a := acts[k]
				fmt.Fprintf(&sb, " %d:%x:%t:%t", k, uint32(a.action), a.fixed, a.final)
			}
			p("actions%s", sb.String())
		}
	}
	filter, err := BuildFilter(s)
	if err != nil {
		p("filter err %v", err)
		p("end")
		return
	}
	p("filter-begin")
	out.WriteString(filter.String())
	p("filter-end")
	ins := programInstructions(&filter)
	raw := make([]byte, 0, 8*len(ins))
	for _, in := range ins {
		raw = append(raw, byte(in.OpCode), byte(in.OpCode>>8), in.JumpIfTrue, in.JumpIfFalse,
			byte(in.K), byte(in.K>>8), byte(in.K>>16), byte(in.K>>24))
	}
	p("bpf %s", hex.EncodeToString(raw))
	p("end")
}

func uptr(v uint) *uint { return &v }

func handCases() {
	emitCase("allow-default", &specs.LinuxSeccomp{DefaultAction: specs.ActAllow})
	emitCase("allow-default-errnoret-ignored", &specs.LinuxSeccomp{DefaultAction: specs.ActAllow, DefaultErrnoRet: uptr(5)})
	emitCase("empty-action", &specs.LinuxSeccomp{})
	emitCase("notify-action", &specs.LinuxSeccomp{DefaultAction: specs.ActNotify})
	emitCase("errno-default", &specs.LinuxSeccomp{
		DefaultAction:   specs.ActErrno,
		DefaultErrnoRet: uptr(38),
		Architectures:   []specs.Arch{specs.ArchX86_64, specs.ArchX86, specs.ArchX32},
		Syscalls: []specs.LinuxSyscall{
			{Names: []string{"read", "write", "close", "exit_group", "nonexistent_call", "chown32"}, Action: specs.ActAllow},
			{Names: []string{"getpid"}, Action: specs.ActErrno},
			{Names: []string{"getppid"}, Action: specs.ActErrno, ErrnoRet: uptr(13)},
			{Names: []string{"gettid"}, Action: specs.ActTrace},
			{Names: []string{"getuid"}, Action: specs.ActTrace, ErrnoRet: uptr(7)},
			{Names: []string{"getgid"}, Action: specs.ActTrap, ErrnoRet: uptr(9)},
			{Names: []string{"geteuid"}, Action: specs.ActLog},
			{Names: []string{"getegid"}, Action: specs.ActKillProcess},
			{Names: []string{"getpgrp"}, Action: specs.ActKillThread},
			{Names: []string{"setsid"}, Action: specs.ActKill},
		},
	})
	emitCase("errnoret-too-big", &specs.LinuxSeccomp{
		DefaultAction: specs.ActAllow,
		Syscalls:      []specs.LinuxSyscall{{Names: []string{"read"}, Action: specs.ActErrno, ErrnoRet: uptr(65536)}},
	})
	emitCase("default-errnoret-too-big", &specs.LinuxSeccomp{DefaultAction: specs.ActTrace, DefaultErrnoRet: uptr(1 << 20)})
	emitCase("errnoret-max", &specs.LinuxSeccomp{
		DefaultAction: specs.ActAllow,
		Syscalls:      []specs.LinuxSyscall{{Names: []string{"read"}, Action: specs.ActErrno, ErrnoRet: uptr(65535)}},
	})
	emitCase("bad-rule-action", &specs.LinuxSeccomp{
		DefaultAction: specs.ActAllow,
		Syscalls:      []specs.LinuxSyscall{{Names: []string{"read"}, Action: "SCMP_ACT_BOGUS"}},
	})
	emitCase("args-and", &specs.LinuxSeccomp{
		DefaultAction: specs.ActErrno,
		Syscalls: []specs.LinuxSyscall{
			{Names: []string{"personality"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{{Index: 0, Value: 0, Op: specs.OpEqualTo}}},
			{Names: []string{"personality"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{{Index: 0, Value: 8, Op: specs.OpEqualTo}}},
			{Names: []string{"personality"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{{Index: 0, Value: 0xffffffff, Op: specs.OpEqualTo}}},
			{Names: []string{"socket"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{
				{Index: 0, Value: 16, Op: specs.OpNotEqual},
				{Index: 1, Value: 3, Op: specs.OpGreaterThan},
				{Index: 2, Value: 4, Op: specs.OpGreaterEqual},
				{Index: 3, Value: 5, Op: specs.OpLessThan},
				{Index: 4, Value: 6, Op: specs.OpLessEqual},
				{Index: 5, Value: 0x7e020000, ValueTwo: 0, Op: specs.OpMaskedEqual},
			}},
			{Names: []string{"clone"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{{Index: 0, Value: 2114060288, ValueTwo: 0, Op: specs.OpMaskedEqual}}},
			{Names: []string{"mmap"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{{Index: 2, Value: 0x100000000, Op: specs.OpLessThan}}},
		},
	})
	emitCase("args-or", &specs.LinuxSeccomp{
		DefaultAction: specs.ActKillProcess,
		Syscalls: []specs.LinuxSyscall{
			{Names: []string{"ioctl", "fcntl"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{
				{Index: 1, Value: 0x5401, Op: specs.OpEqualTo},
				{Index: 1, Value: 0x5413, Op: specs.OpEqualTo},
				{Index: 0, Value: 2, Op: specs.OpLessEqual},
			}},
			{Names: []string{"read", "write"}, Action: specs.ActAllow},
		},
	})
	emitCase("bad-index", &specs.LinuxSeccomp{
		DefaultAction: specs.ActAllow,
		Syscalls:      []specs.LinuxSyscall{{Names: []string{"read"}, Action: specs.ActErrno, Args: []specs.LinuxSeccompArg{{Index: 6, Op: specs.OpEqualTo}}}},
	})
	emitCase("bad-op", &specs.LinuxSeccomp{
		DefaultAction: specs.ActAllow,
		Syscalls:      []specs.LinuxSyscall{{Names: []string{"read"}, Action: specs.ActErrno, Args: []specs.LinuxSeccompArg{{Index: 0, Op: "SCMP_CMP_BOGUS"}}}},
	})
	emitCase("bad-op-or", &specs.LinuxSeccomp{
		DefaultAction: specs.ActAllow,
		Syscalls: []specs.LinuxSyscall{{Names: []string{"read"}, Action: specs.ActErrno, Args: []specs.LinuxSeccompArg{
			{Index: 0, Op: specs.OpEqualTo}, {Index: 0, Op: ""},
		}}},
	})
	emitCase("fixed-and-final", &specs.LinuxSeccomp{
		DefaultAction: specs.ActErrno,
		Syscalls: []specs.LinuxSyscall{
			{Names: []string{"read"}, Action: specs.ActAllow},
			{Names: []string{"read"}, Action: specs.ActKillProcess},
			{Names: []string{"write"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{{Index: 0, Value: 1, Op: specs.OpEqualTo}}},
			{Names: []string{"write"}, Action: specs.ActAllow},
			{Names: []string{"openat"}, Action: specs.ActErrno, Args: []specs.LinuxSeccompArg{{Index: 0, Value: 1, Op: specs.OpEqualTo}}},
			{Names: []string{"close"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{{Index: 0, Value: 1, Op: specs.OpEqualTo}}},
			{Names: []string{"close"}, Action: specs.ActErrno},
			{Names: []string{"dup"}, Action: specs.ActErrno, ErrnoRet: uptr(1)},
			{Names: []string{"dup2"}, Action: specs.ActTrace, Args: []specs.LinuxSeccompArg{{Index: 0, Value: 1, Op: specs.OpEqualTo}}},
			{Names: []string{"dup2"}, Action: specs.ActTrace, Args: []specs.LinuxSeccompArg{{Index: 0, Value: 2, Op: specs.OpEqualTo}}},
			{Names: []string{}, Action: specs.ActAllow},
			{Names: []string{"nonexistent_only"}, Action: specs.ActAllow},
		},
	})
	emitCase("flags-and-listener", &specs.LinuxSeccomp{
		DefaultAction:    specs.ActLog,
		Flags:            []specs.LinuxSeccompFlag{specs.LinuxSeccompFlagLog, specs.LinuxSeccompFlagSpecAllow},
		ListenerPath:     "/run/listener.sock",
		ListenerMetadata: "meta",
		Syscalls:         []specs.LinuxSyscall{{Names: []string{"kill", "tgkill"}, Action: specs.ActTrap}},
	})
}

// containerdCases runs the real containerd default profile, which follows
// docker's default profile.
func containerdCases() {
	emitCase("containerd-default", cseccomp.DefaultProfile(&specs.Spec{Process: &specs.Process{Capabilities: &specs.LinuxCapabilities{}}}))
	all := []string{
		"CAP_DAC_READ_SEARCH", "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_CHROOT", "CAP_SYS_MODULE",
		"CAP_SYS_PACCT", "CAP_SYS_PTRACE", "CAP_SYS_RAWIO", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG",
		"CAP_SYS_NICE", "CAP_SYSLOG", "CAP_BPF", "CAP_PERFMON", "CAP_SYS_RESOURCE",
	}
	emitCase("containerd-allcaps", cseccomp.DefaultProfile(&specs.Spec{Process: &specs.Process{Capabilities: &specs.LinuxCapabilities{Bounding: all}}}))
	emitCase("containerd-sysadmin", cseccomp.DefaultProfile(&specs.Spec{Process: &specs.Process{Capabilities: &specs.LinuxCapabilities{Bounding: []string{"CAP_SYS_ADMIN", "CAP_SYS_PTRACE"}}}}))
}

var (
	randNames = []string{
		"read", "write", "open", "close", "stat", "fstat", "mmap", "munmap", "ioctl", "socket",
		"clone", "clone3", "execve", "kill", "personality", "ptrace", "mount", "umount2", "unshare",
		"setns", "bpf", "perf_event_open", "keyctl", "add_key", "chown32", "socketcall", "_llseek",
		"nosuchcall", "getpid", "futex", "epoll_wait", "openat", "openat2", "io_uring_setup",
	}
	randActions = []specs.LinuxSeccompAction{
		specs.ActKill, specs.ActKillProcess, specs.ActKillThread, specs.ActTrap, specs.ActErrno,
		specs.ActTrace, specs.ActAllow, specs.ActLog,
	}
	randOps = []specs.LinuxSeccompOperator{
		specs.OpNotEqual, specs.OpLessThan, specs.OpLessEqual, specs.OpEqualTo,
		specs.OpGreaterEqual, specs.OpGreaterThan, specs.OpMaskedEqual,
	}
	randValues = []uint64{0, 1, 2, 3, 0x7f, 0x80, 0xffff, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 0xffffffff00000000, ^uint64(0)}
)

func randAction(r *rand.Rand) (specs.LinuxSeccompAction, *uint) {
	a := randActions[r.IntN(len(randActions))]
	var ret *uint
	if r.IntN(3) == 0 {
		ret = uptr(uint(r.IntN(200)))
	}
	return a, ret
}

func randomCase(i int) {
	name := fmt.Sprintf("random-%02d", i)
	var seed uint64
	for _, c := range name {
		seed = seed*131 + uint64(c)
	}
	r := rand.New(rand.NewPCG(seed, 0x6f6369))
	s := &specs.LinuxSeccomp{}
	s.DefaultAction, s.DefaultErrnoRet = randAction(r)
	n := r.IntN(8)
	for j := 0; j < n; j++ {
		var sc specs.LinuxSyscall
		sc.Action, sc.ErrnoRet = randAction(r)
		for k := 1 + r.IntN(4); k > 0; k-- {
			sc.Names = append(sc.Names, randNames[r.IntN(len(randNames))])
		}
		if r.IntN(2) == 0 {
			for k := 1 + r.IntN(4); k > 0; k-- {
				sc.Args = append(sc.Args, specs.LinuxSeccompArg{
					Index:    uint(r.IntN(6)),
					Value:    randValues[r.IntN(len(randValues))],
					ValueTwo: randValues[r.IntN(len(randValues))],
					Op:       randOps[r.IntN(len(randOps))],
				})
			}
		}
		s.Syscalls = append(s.Syscalls, sc)
	}
	emitCase(name, s)
}

func main() {
	log.SetLevel(log.Warning)
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: discard{}}})
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	out = bufio.NewWriter(f)
	defer out.Flush()
	handCases()
	containerdCases()
	for i := 0; i < 40; i++ {
		randomCase(i)
	}
}

type discard struct{}

func (discard) Write(b []byte) (int, error) { return len(b), nil }
