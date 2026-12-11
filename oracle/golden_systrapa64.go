package main

// Golden data for the linux/arm64 paths of the systrap engine
// (pkg/sentry/platform/systrap). The oracle host is linux/amd64, so the
// step builds a temporary nested module under z.gfire.dev/gvx:
//
//   - stubs.txt holds the machine code of initStubProcess (stub_arm64.s) and
//     of the helpers of lib_arm64.s and icache_xplat_arm64.s, read from the
//     symbol table of a linux/arm64 binary that links the real package.
//   - helpers.txt runs the arm64 register helpers of subprocess_arm64.go,
//     the register setup of detach in syscall_thread_arm64.go, the platform
//     filters of filters.go and filters_arm64.go, cputicksFreq of
//     systrap_arm64.go, rseqSig, hostarch.ESRAccessType, and the trap table
//     size of usertrap_arm64.go. The helpers compile against the arm64
//     shadow of pkg/sentry/arch (as golden_ptrace.go does), and the unix.SYS_
//     numbers of the copies become their linux/arm64 values.

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/imports"
)

func init() { registerGolden("systrapa64", goldenSystrapA64) }

// systrapA64Module is the module path of the shadow build.
const systrapA64Module = "z.gfire.dev/gvx/systrapa64shadow"

// systrapA64Cut names the declarations that the helper program copies, by
// file of the reference tree. A method is named Recv.Name; a name of a
// constant or variable copies its whole declaration.
var systrapA64Cut = []struct {
	file  string
	names []string
}{
	{"pkg/sentry/platform/systrap/subprocess_arm64.go", []string{
		"initRegsRipAdjustment", "createSyscallRegs", "updateSyscallRegs", "syscallReturnValue",
		"dumpRegs", "thread.adjustInitRegsRip", "initChildProcessPPID", "maybePatchSignalInfo",
		"subprocess.restoreArchSpecificState", "subprocess.retrieveArchSpecificState",
		"setArchSpecificRegs", "sigErrorToAccessType",
	}},
	{"pkg/sentry/platform/systrap/syscall_thread_arm64.go", []string{"syscallThread.detach"}},
	{"pkg/sentry/platform/systrap/systrap_arm64.go", []string{"typicalCNTFRQ", "cputicksFreq"}},
	{"pkg/sentry/platform/systrap/filters.go", []string{
		"sysmsgThreadPriorityVarName", "selfPIDVarName", "systrapSeccomp",
		"systrapSeccomp.SyscallFilters", "systrapSeccomp.HottestSyscalls",
	}},
	{"pkg/sentry/platform/systrap/filters_arm64.go", []string{"archSyscallFilters", "hottestSyscalls"}},
	{"pkg/sentry/platform/systrap/rseq_xplat_arm64.go", []string{"rseqSig"}},
	{"pkg/sentry/platform/systrap/stub_defs.go", []string{"_NEW_STUB", "_RUN_SYSCALL_LOOP", "_RUN_SECCOMP_LOOP"}},
	{"pkg/sentry/platform/systrap/subprocess.go", []string{"ERESTARTNOINTR"}},
	{"pkg/sentry/platform/systrap/syscall_thread_defs.go", []string{"syscallSentryMessage"}},
	{"pkg/hostarch/hostarch_arm64.go", []string{"_ESR_ELx_EC_SHIFT", "ESRAccessType"}},
	{"pkg/sentry/platform/systrap/usertrap/usertrap_arm64.go", []string{"trapNR", "trapSize", "TrapTableSize"}},
}

// systrapA64Symbols are the machine code symbols of the linux/arm64 build.
var systrapA64Symbols = []string{"initStubProcess", "cputicks", "getCNTFRQ", "flushICache", "readDCZID"}

func goldenSystrapA64(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	tmp, err := os.MkdirTemp(oracleDir, "systrapa64_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module "+systrapA64Module+"\n", 1)
	m = strings.Replace(m, "=> ../.references", "=> "+refs, 1)
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(m), 0o644); err != nil {
		return err
	}
	sum, err := os.ReadFile(filepath.Join(oracleDir, "go.sum"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "go.sum"), sum, 0o644); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := systrapA64Stubs(tmp, filepath.Join(abs, "stubs.txt")); err != nil {
		return err
	}
	if err := systrapA64Arch(refs, tmp); err != nil {
		return err
	}
	if err := systrapA64Helpers(oracleDir, refs, tmp); err != nil {
		return err
	}
	cmd := exec.Command("go", "run", "./a64main", abs)
	cmd.WaitDelay = time.Minute
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("systrapa64 helpers: %v: %s", err, stderr.String())
	}
	return nil
}

// systrapA64Stubs builds a linux/arm64 program that links the real systrap
// package and writes the bytes of its assembly symbols.
func systrapA64Stubs(tmp, out string) error {
	prog := filepath.Join(tmp, "stubprog")
	if err := os.Mkdir(prog, 0o755); err != nil {
		return err
	}
	const main = `package main

import (
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap"
)

func main() { _, _ = systrap.New(platform.Options{}) }
`
	if err := os.WriteFile(filepath.Join(prog, "main.go"), []byte(main), 0o644); err != nil {
		return err
	}
	bin := filepath.Join(tmp, "stubprog_arm64")
	cmd := exec.Command("go", "build", "-o", bin, "./stubprog")
	cmd.WaitDelay = time.Minute
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("build arm64 stub program: %v: %s", err, stderr.String())
	}
	var ferr error
	err := createText(out, func(w *bufio.Writer) {
		for _, s := range systrapA64Symbols {
			code, err := ptraceSymbolBytes(bin, "z.gfire.dev/gvx/pkg/sentry/platform/systrap."+s)
			if err != nil {
				ferr = err
				return
			}
			fmt.Fprintf(w, "stub arm64 %s %d %x\n", s, len(code), code)
		}
	})
	if err != nil {
		return err
	}
	return ferr
}

// systrapA64Arch writes the arm64 shadow of pkg/sentry/arch as package arch
// of the module, as ptraceArm64Shadow does.
func systrapA64Arch(refs, tmp string) error {
	archSrc := filepath.Join(refs, "pkg", "sentry", "arch")
	archDir := filepath.Join(tmp, "arch")
	if err := os.MkdirAll(filepath.Join(archDir, "fpu"), 0o755); err != nil {
		return err
	}
	for _, name := range archShadowFpu {
		if err := archShadowCopy(filepath.Join(archSrc, "fpu", name), filepath.Join(archDir, "fpu", archSuffix.Replace(name)), "fpu", "fpu"); err != nil {
			return err
		}
	}
	for _, name := range archShadowArch {
		if err := archShadowCopy(filepath.Join(archSrc, name), filepath.Join(archDir, archSuffix.Replace(name)), "arch", "arch"); err != nil {
			return err
		}
	}
	if err := ptraceRewriteImports(archDir, `"`+archShadowModule+`/fpu"`, `"`+systrapA64Module+`/arch/fpu"`); err != nil {
		return err
	}
	regs, err := archShadowPtraceRegs(filepath.Join(refs, "pkg", "abi", "linux"))
	if err != nil {
		return err
	}
	regs = bytes.Replace(regs, []byte("\npackage main\n"), []byte("\npackage arch\n"), 1)
	return os.WriteFile(filepath.Join(archDir, "ptraceregs_xarm.go"), regs, 0o644)
}

// systrapA64DeclName returns the name of a function declaration, with its
// receiver type for a method.
func systrapA64DeclName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	t := d.Recv.List[0].Type
	if st, ok := t.(*ast.StarExpr); ok {
		t = st.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + d.Name.Name
	}
	return d.Name.Name
}

// systrapA64Sys matches the syscall numbers of the copies.
var systrapA64Sys = regexp.MustCompile(`unix\.SYS_[A-Z0-9_]+`)

// systrapA64Helpers writes package main of the helper program: the cut
// declarations, the stand-ins, and the emitter.
func systrapA64Helpers(oracleDir, refs, tmp string) error {
	var sb strings.Builder
	sb.WriteString("package main\n\n")
	sb.WriteString("import (\n\t\"fmt\"\n\t\"runtime\"\n\t\"strings\"\n\n\t\"z.gfire.dev/gvx/internal/xsys/unix\"\n\t\"z.gfire.dev/gvx/pkg/abi/linux\"\n\t\"z.gfire.dev/gvx/pkg/seccomp\"\n\t\"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp\"\n\t\"z.gfire.dev/gvx/pkg/sentry/platform/systrap/sysmsg\"\n\t\"" + systrapA64Module + "/arch\"\n)\n\n")
	sb.WriteString("var _ = fmt.Sprint\nvar _ = strings.Builder{}\nvar _ = linux.SIGSYS\nvar _ = runtime.GOOS\nvar _ = seccomp.MatchAll{}\nvar _ = precompiledseccomp.Values{}\nvar _ = sysmsg.ContextStateNone\nvar _ unix.Errno\n\n")
	fset := token.NewFileSet()
	for _, c := range systrapA64Cut {
		path := filepath.Join(refs, filepath.FromSlash(c.file))
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, path, b, parser.ParseComments)
		if err != nil {
			return err
		}
		want := map[string]bool{}
		for _, n := range c.names {
			want[n] = true
		}
		found := map[string]bool{}
		for _, d := range f.Decls {
			keep := false
			switch d := d.(type) {
			case *ast.FuncDecl:
				if n := systrapA64DeclName(d); want[n] {
					keep, found[n] = true, true
				}
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					switch sp := sp.(type) {
					case *ast.TypeSpec:
						if want[sp.Name.Name] {
							keep, found[sp.Name.Name] = true, true
						}
					case *ast.ValueSpec:
						for _, n := range sp.Names {
							if want[n.Name] {
								keep, found[n.Name] = true, true
							}
						}
					}
				}
			}
			if keep {
				start := d.Pos()
				if fd, ok := d.(*ast.FuncDecl); ok && fd.Doc != nil {
					start = fd.Doc.Pos()
				}
				sb.Write(b[fset.Position(start).Offset:fset.Position(d.End()).Offset])
				sb.WriteString("\n\n")
			}
		}
		for _, n := range c.names {
			if !found[n] {
				return fmt.Errorf("%s: no declaration %s", c.file, n)
			}
		}
	}
	s := sb.String()
	// The stand-ins of the host calls of detach.
	s = strings.ReplaceAll(s, "hostsyscall.RawSyscallErrno(", "a64RawSyscallErrno(")
	// The hostarch helper lives in this package.
	s = strings.ReplaceAll(s, "hostarch.ESRAccessType(", "ESRAccessType(")
	// The linux/arm64 syscall numbers.
	names := map[string]bool{}
	for _, n := range systrapA64Sys.FindAllString(s, -1) {
		names[strings.TrimPrefix(n, "unix.")] = true
	}
	var list []string
	for n := range names {
		list = append(list, n)
	}
	sort.Strings(list)
	vals, err := systrapA64Consts(oracleDir, "z.gfire.dev/gvx/internal/xsys/unix", list)
	if err != nil {
		return err
	}
	s = systrapA64Sys.ReplaceAllStringFunc(s, func(n string) string {
		return fmt.Sprintf("uintptr(%d)", vals[strings.TrimPrefix(n, "unix.")])
	})
	out, err := imports.Process("helpers_xarm.go", []byte(s), nil)
	if err != nil {
		return fmt.Errorf("arm64 helpers: %w\n%s", err, s)
	}
	mainDir := filepath.Join(tmp, "a64main")
	if err := os.Mkdir(mainDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(mainDir, "helpers_xarm.go"), out, 0o644); err != nil {
		return err
	}
	for _, e := range []string{"fakes.go", "emit.go"} {
		b, err := os.ReadFile(filepath.Join(oracleDir, "systrapa64shadow", e))
		if err != nil {
			return err
		}
		b = []byte(buildLine.ReplaceAllString(string(b), ""))
		b = bytes.ReplaceAll(b, []byte("z.gfire.dev/gvx/systrapa64shadow/arch"), []byte(systrapA64Module+"/arch"))
		if err := os.WriteFile(filepath.Join(mainDir, "zz_"+e), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// systrapA64Consts type-checks pattern for linux/arm64 and returns the named
// integer constants.
func systrapA64Consts(dir, pattern string, names []string) (map[string]int64, error) {
	cfg := &packages.Config{
		Mode: packages.NeedTypes | packages.NeedName,
		Dir:  dir,
		Env:  append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(cfg, pattern)
	if err != nil {
		return nil, err
	}
	if len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
		return nil, fmt.Errorf("load %s for linux/arm64: %v", pattern, pkgs[0].Errors)
	}
	out := map[string]int64{}
	for _, n := range names {
		obj, ok := pkgs[0].Types.Scope().Lookup(n).(*types.Const)
		if !ok {
			return nil, fmt.Errorf("%s: %s is not a constant on linux/arm64", pattern, n)
		}
		v, ok := constant.Int64Val(constant.ToInt(obj.Val()))
		if !ok {
			return nil, fmt.Errorf("%s: %s is not an integer", pattern, n)
		}
		out[n] = v
	}
	return out, nil
}
