package main

// Golden data for runsc/gofer/fs, runsc/gofer/fs/filter (and its config
// package), and runsc/gofer/filter.
//
//   - filters.txt holds the gofer seccomp programs: every precompiled
//     variant, rendered with fixed variables, and the shared rule sets
//     built alone.
//   - sysno.txt holds the syscall numbers the filters name, for linux/amd64
//     and linux/arm64, read from internal/xsys/unix with go/packages.
//   - server.txt comes from goferfs_golden_test.go in a fresh go test
//     process: the Go gofer server over a temporary tree. It needs root,
//     because the tree has other owners and device nodes; without root
//     (a CI runner) the step keeps the committed server.txt.

import (
	"bufio"
	"fmt"
	"go/constant"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/tools/go/packages"

	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
	goferfilter "z.gfire.dev/gvx/runsc/gofer/filter"
	fsfilter "z.gfire.dev/gvx/runsc/gofer/fs/filter"
	fsfilterconfig "z.gfire.dev/gvx/runsc/gofer/fs/filter/config"
)

func init() { registerGolden("goferfs", goldenGoferFs) }

func goldenGoferFs(dir string) error {
	if err := goferfsFilters(filepath.Join(dir, "filters.txt")); err != nil {
		return err
	}
	if err := goferfsSysnos(filepath.Join(dir, "sysno.txt")); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "goferfs: server.txt skipped, keeping the committed data: needs root")
		data, err := os.ReadFile(filepath.Join("..", "tests", "golden", "goferfs", "server.txt"))
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, "server.txt"), data, 0o644)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenGoferFs$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_GOFERFS="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}

// goferfsInsns formats built BPF instructions as the ptrace golden does.
func goferfsInsns(insns []goferfsInsn) string {
	var sb strings.Builder
	for i, in := range insns {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%04x:%02x:%02x:%08x", in.op, in.jt, in.jf, in.k)
	}
	return fmt.Sprintf("%d %s", len(insns), sb.String())
}

type goferfsInsn struct {
	op     uint16
	jt, jf uint8
	k      uint32
}

// goferfsBuild builds rules as one allow rule set with the default options.
func goferfsBuild(rules seccomp.SyscallRules) ([]goferfsInsn, error) {
	p := &seccomp.Program{RuleSets: []seccomp.RuleSet{{Rules: rules, Action: seccomp.Allow}}}
	insns, _, err := p.Build()
	if err != nil {
		return nil, err
	}
	out := make([]goferfsInsn, len(insns))
	for i, in := range insns {
		out[i] = goferfsInsn{in.OpCode, in.JumpIfTrue, in.JumpIfFalse, in.K}
	}
	return out, nil
}

// goferfsFilters writes filters.txt:
//
//	access <n> <String()>
//	key <ConfigKey()> <warnings joined by '|' or ->
//	pre <name> <var names> <bytecode words>
//	render <name> <instructions>      with self_pid=4242 and proc_self_fd=7
//	rules <name> <instructions>       a gofer/filter rule set built alone
//	instrumentation <size>
//	precompiled <names>               fs/filter's precompiled list
func goferfsFilters(path string) error {
	var ferr error
	err := createText(path, func(w *bufio.Writer) {
		for a := fsfilterconfig.HostFSNone; a <= fsfilterconfig.HostFSReadWrite+1; a++ {
			fmt.Fprintf(w, "access %d %s\n", int(a), a)
		}
		for _, opt := range []fsfilterconfig.Options{
			{},
			{UDSOpenEnabled: true, ProfileEnabled: true, HostFS: fsfilterconfig.HostFSReadOnly},
			{UDSCreateEnabled: true, CgoEnabled: true, HostFS: fsfilterconfig.HostFSReadWrite},
			{ExtraRules: []seccomp.SyscallRules{seccomp.NewSyscallRules()}},
		} {
			warnings := "-"
			if ws := opt.Warnings(); len(ws) > 0 {
				warnings = strings.ReplaceAll(strings.Join(ws, "|"), " ", "_")
			}
			fmt.Fprintf(w, "key %s %s\n", strings.ReplaceAll(opt.ConfigKey(), " ", ","), warnings)
		}
		progs, err := fsfilterconfig.PrecompiledPrograms()
		if err != nil {
			ferr = err
			return
		}
		for _, p := range progs {
			var names []string
			for n := range p.VarOffsets {
				names = append(names, n)
			}
			sort.Strings(names)
			name := strings.ReplaceAll(p.Name, " ", ",")
			fmt.Fprintf(w, "pre %s %s %s\n", name, strings.Join(names, ","), ptraceWords(p.Bytecode32))
			vars := precompiledseccomp.Values{}
			vars.SetUint64(goferfilter.SelfPIDVarName, 4242)
			if _, ok := p.VarOffsets["proc_self_fd"]; ok {
				vars["proc_self_fd"] = 7
			}
			insns, err := p.RenderInstructions(vars)
			if err != nil {
				ferr = err
				return
			}
			out := make([]goferfsInsn, len(insns))
			for i, in := range insns {
				out[i] = goferfsInsn{in.OpCode, in.JumpIfTrue, in.JumpIfFalse, in.K}
			}
			fmt.Fprintf(w, "render %s %s\n", name, goferfsInsns(out))
		}
		for _, r := range []struct {
			name  string
			rules seccomp.SyscallRules
		}{
			{"selfpid", goferfilter.SelfPIDFilters(4242)},
			{"cgo", goferfilter.CgoFilters()},
			{"profile", goferfilter.ProfileFilters()},
		} {
			insns, err := goferfsBuild(r.rules)
			if err != nil {
				ferr = err
				return
			}
			fmt.Fprintf(w, "rules %s %s\n", r.name, goferfsInsns(insns))
		}
		fmt.Fprintf(w, "instrumentation %d\n", goferfilter.InstrumentationFilters().Size())
		fmt.Fprintf(w, "precompiled %d %v\n", len(fsfilter.ListPrecompiled()), fsfilter.PrecompilationDisabledAtBuildTime)
		fmt.Fprintf(w, "vendor %q\n", fsfilter.HostVendorSyscalls().Key())
	})
	if err != nil {
		return err
	}
	return ferr
}

// goferfsSysnoNames lists the syscall numbers the gofer filters name.
var goferfsSysnoNames = []string{
	"ACCEPT4", "BIND", "BRK", "CLOCK_GETTIME", "CLOCK_NANOSLEEP", "CLONE", "CLONE3", "CLOSE",
	"CONNECT", "DUP", "EPOLL_CTL", "EPOLL_PWAIT", "EVENTFD2", "EXIT", "EXIT_GROUP", "FALLOCATE",
	"FCHMOD", "FCHMODAT", "FCHOWNAT", "FCNTL", "FGETXATTR", "FLISTXATTR", "FREMOVEXATTR",
	"FSETXATTR", "FSTATAT", "FSTATFS", "FSYNC", "FTRUNCATE", "FUTEX", "GETCPU", "GETDENTS64",
	"GETEUID", "GETEGID", "GETPID", "GETRANDOM", "GETTID", "GETTIMEOFDAY", "LGETXATTR", "LINKAT",
	"LISTEN", "LLISTXATTR", "LREMOVEXATTR", "LSEEK", "LSETXATTR", "MADVISE", "MEMFD_CREATE",
	"MKDIRAT", "MKNODAT", "MMAP", "MPROTECT", "MUNLOCK", "MUNMAP", "NANOSLEEP", "NEWFSTATAT",
	"OPENAT", "OPENAT2", "PPOLL", "PRCTL", "PREAD64", "PWRITE64", "READ", "READLINKAT", "RECVMSG",
	"RENAMEAT2", "RESTART_SYSCALL", "RSEQ", "RT_SIGACTION", "RT_SIGPROCMASK", "RT_SIGRETURN",
	"SCHED_GETAFFINITY", "SCHED_YIELD", "SENDMSG", "SETGROUPS", "SETITIMER", "SETREGID",
	"SETREUID", "SET_ROBUST_LIST", "SHUTDOWN", "SIGALTSTACK", "SOCKET", "SOCKETPAIR", "STATX",
	"SYMLINKAT", "TGKILL", "TIMER_CREATE", "TIMER_DELETE", "TIMER_SETTIME", "UMASK", "UNLINKAT",
	"UTIMENSAT", "WRITE",
}

// goferfsSysnos writes sysno.txt: "<name> <amd64> <arm64>", with -1 for a
// name the architecture does not define.
func goferfsSysnos(path string) error {
	var vals [2]map[string]int64
	for i, arch := range []string{"amd64", "arm64"} {
		cfg := &packages.Config{
			Mode: packages.NeedTypes | packages.NeedName,
			Env:  append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0"),
		}
		pkgs, err := packages.Load(cfg, "z.gfire.dev/gvx/internal/xsys/unix")
		if err != nil {
			return err
		}
		if len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
			return fmt.Errorf("load unix/%s: %v", arch, pkgs[0].Errors)
		}
		vals[i] = map[string]int64{}
		scope := pkgs[0].Types.Scope()
		for _, n := range goferfsSysnoNames {
			vals[i][n] = -1
			obj := scope.Lookup("SYS_" + n)
			if obj == nil {
				continue
			}
			c, ok := obj.(interface{ Val() constant.Value })
			if !ok {
				continue
			}
			v, exact := constant.Int64Val(c.Val())
			if !exact {
				return fmt.Errorf("SYS_%s/%s is not an int64", n, arch)
			}
			vals[i][n] = v
		}
	}
	return createText(path, func(w *bufio.Writer) {
		for _, n := range goferfsSysnoNames {
			fmt.Fprintf(w, "%s %d %d\n", n, vals[0][n], vals[1][n])
		}
	})
}
