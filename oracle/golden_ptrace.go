package main

// Golden data for pkg/sentry/platform/ptrace, its stubfilter package, and
// pkg/sentry/platform/kvm/mmapfilter.
//
// filters.txt comes from the importable filter packages. The rest comes from
// a temporary nested module under z.gfire.dev/gvx, because the ptrace
// package imports internal packages and keeps its helpers unexported:
//
//   - stubs.txt holds the machine code of the stub assembly function for
//     amd64 and arm64, read from the symbol table of cross-built binaries.
//   - amd64.txt holds the register helpers of subprocess_amd64.go and the
//     other pure parts of the package. A copy of the package, renamed to
//     package main with its assembly, runs oracle/ptraceshadow/emit_amd64.go.
//   - e2e.txt runs real guest code through the copied engine with ptrace.
//   - arm64.txt holds the register helpers of subprocess_arm64.go, compiled
//     on the amd64 host against the arm64 shadow of pkg/sentry/arch.

import (
	"bufio"
	"bytes"
	"debug/elf"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/tools/imports"

	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform/kvm/mmapfilter"
	"z.gfire.dev/gvx/pkg/sentry/platform/ptrace/stubfilter"
)

func init() { registerGolden("ptrace", goldenPtrace) }

// ptraceShadowModule is the module path of the shadow build.
const ptraceShadowModule = "z.gfire.dev/gvx/ptraceshadow"

func goldenPtrace(dir string) error {
	if err := ptraceFilters(filepath.Join(dir, "filters.txt")); err != nil {
		return err
	}
	return ptraceShadow(dir)
}

func ptraceWords(ws []uint32) string {
	var sb strings.Builder
	for i, w := range ws {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%08x", w)
	}
	return sb.String()
}

// ptraceProgramLines writes the built instructions and the precompiled form
// of one program.
func ptraceProgramLines(w *bufio.Writer, name string, fn func(precompiledseccomp.Values) *seccomp.Program) error {
	insns, _, err := fn(nil).Build()
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	var sb strings.Builder
	for i, in := range insns {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%04x:%02x:%02x:%08x", in.OpCode, in.JumpIfTrue, in.JumpIfFalse, in.K)
	}
	fmt.Fprintf(w, "build %s %d %s\n", name, len(insns), sb.String())
	p, err := precompiledseccomp.Precompile(name, nil, fn)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	fmt.Fprintf(w, "pre %s %d %s\n", p.Name, len(p.VarOffsets), ptraceWords(p.Bytecode32))
	return nil
}

func ptraceFilters(path string) error {
	var ferr error
	err := createText(path, func(w *bufio.Writer) {
		for _, a := range stubfilter.DefaultActions {
			fmt.Fprintf(w, "action %s %s\n", a, stubfilter.ProgramName(a))
			a := a
			if err := ptraceProgramLines(w, stubfilter.ProgramName(a), func(precompiledseccomp.Values) *seccomp.Program {
				return stubfilter.Program(a)
			}); err != nil {
				ferr = err
				return
			}
		}
		progs, err := stubfilter.PrecompiledPrograms()
		if err != nil {
			ferr = err
			return
		}
		for _, p := range progs {
			fmt.Fprintf(w, "stubpre %s %s\n", p.Name, ptraceWords(p.Bytecode32))
		}
		fmt.Fprintf(w, "mmapname %s\n", mmapfilter.ProgramName)
		if err := ptraceProgramLines(w, mmapfilter.ProgramName, mmapfilter.Program); err != nil {
			ferr = err
			return
		}
		progs, err = mmapfilter.PrecompiledPrograms()
		if err != nil {
			ferr = err
			return
		}
		for _, p := range progs {
			fmt.Fprintf(w, "mmappre %s %s\n", p.Name, ptraceWords(p.Bytecode32))
		}
	})
	if err != nil {
		return err
	}
	return ferr
}

// ptraceShadow builds the nested module and runs its programs.
func ptraceShadow(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	tmp, err := os.MkdirTemp(oracleDir, "ptraceshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module "+ptraceShadowModule+"\n", 1)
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

	// The stub machine code of both architectures.
	if err := ptraceStubs(oracleDir, tmp, filepath.Join(abs, "stubs.txt")); err != nil {
		return err
	}

	// The amd64 package copy with its assembly.
	src := filepath.Join(refs, "pkg", "sentry", "platform", "ptrace")
	amd := filepath.Join(tmp, "amd64main")
	if err := os.Mkdir(amd, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasSuffix(name, "_test.go") || !(strings.HasSuffix(name, ".go") || strings.HasSuffix(name, ".s")) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		s := string(b)
		if strings.HasSuffix(name, ".go") {
			clause := "\npackage ptrace\n"
			if !strings.Contains(s, clause) {
				return fmt.Errorf("%s: no package clause", name)
			}
			s = strings.Replace(s, clause, "\npackage main\n", 1)
		}
		if err := os.WriteFile(filepath.Join(amd, name), []byte(s), 0o644); err != nil {
			return err
		}
	}
	if err := ptraceCopyEmitter(oracleDir, "emit_amd64.go", filepath.Join(amd, "zz_emit_xamd.go")); err != nil {
		return err
	}
	if err := ptraceRun(tmp, nil, "./amd64main", abs); err != nil {
		return fmt.Errorf("amd64 shadow: %w", err)
	}

	// The arm64 helpers against the arm64 shadow of pkg/sentry/arch.
	if err := ptraceArm64Shadow(oracleDir, refs, tmp); err != nil {
		return err
	}
	if err := ptraceRun(tmp, nil, "./arm64main", abs); err != nil {
		return fmt.Errorf("arm64 shadow: %w", err)
	}
	return nil
}

func ptraceCopyEmitter(oracleDir, name, to string) error {
	b, err := os.ReadFile(filepath.Join(oracleDir, "ptraceshadow", name))
	if err != nil {
		return err
	}
	return os.WriteFile(to, []byte(buildLine.ReplaceAllString(string(b), "")), 0o644)
}

// ptraceRun runs a package of the shadow module with go run.
func ptraceRun(tmp string, env []string, pkg string, args ...string) error {
	cmd := exec.Command("go", append([]string{"run", pkg}, args...)...)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Dir = tmp
	cmd.Env = append(append(os.Environ(), "GOFLAGS=-mod=mod"), env...)
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("%v: %s", err, stderr.String())
	}
	return nil
}

// ptraceStubs cross-builds a program that links the real ptrace package for
// each architecture and writes the bytes of its stub symbol.
func ptraceStubs(oracleDir, tmp, out string) error {
	prog := filepath.Join(tmp, "stubprog")
	if err := os.Mkdir(prog, 0o755); err != nil {
		return err
	}
	const main = `package main

import "z.gfire.dev/gvx/pkg/sentry/platform/ptrace"

func main() { _, _ = ptrace.New() }
`
	if err := os.WriteFile(filepath.Join(prog, "main.go"), []byte(main), 0o644); err != nil {
		return err
	}
	var ferr error
	err := createText(out, func(w *bufio.Writer) {
		for _, goarch := range []string{"amd64", "arm64"} {
			bin := filepath.Join(tmp, "stubprog_"+goarch)
			cmd := exec.Command("go", "build", "-o", bin, "./stubprog")
			cmd.WaitDelay = time.Minute
			cmd.Dir = tmp
			cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := runNested(cmd); err != nil {
				ferr = fmt.Errorf("build %s: %v: %s", goarch, err, stderr.String())
				return
			}
			code, err := ptraceSymbolBytes(bin, "z.gfire.dev/gvx/pkg/sentry/platform/ptrace.stub")
			if err != nil {
				ferr = err
				return
			}
			fmt.Fprintf(w, "stub %s %d %x\n", goarch, len(code), code)
		}
	})
	if err != nil {
		return err
	}
	return ferr
}

// ptraceSymbolBytes returns the bytes of a function symbol of an ELF file.
func ptraceSymbolBytes(bin, name string) ([]byte, error) {
	f, err := elf.Open(bin)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	syms, err := f.Symbols()
	if err != nil {
		return nil, err
	}
	for _, s := range syms {
		if s.Name != name && s.Name != name+".abi0" {
			continue
		}
		sec := f.Sections[s.Section]
		b := make([]byte, s.Size)
		if _, err := sec.ReadAt(b, int64(s.Value-sec.Addr)); err != nil {
			return nil, err
		}
		return b, nil
	}
	return nil, fmt.Errorf("%s: no symbol %s", bin, name)
}

// ptraceArm64Funcs are the declarations of subprocess_arm64.go that the
// arm64 shadow compiles, together with the restart errnos of subprocess.go.
var ptraceArm64Funcs = map[string]bool{
	"createSyscallRegs":    true,
	"isSingleStepping":     true,
	"updateSyscallRegs":    true,
	"syscallReturnValue":   true,
	"dumpRegs":             true,
	"initChildProcessPPID": true,
	"patchSignalInfo":      true,
}

// ptraceArm64Shadow writes the arm64 arch shadow as package arch of the
// module, and the arm64 helpers of the ptrace package as package main.
func ptraceArm64Shadow(oracleDir, refs, tmp string) error {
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
	// archShadowCopy points the fpu import at the arch shadow module.
	if err := ptraceRewriteImports(archDir, `"`+archShadowModule+`/fpu"`, `"`+ptraceShadowModule+`/arch/fpu"`); err != nil {
		return err
	}
	regs, err := archShadowPtraceRegs(filepath.Join(refs, "pkg", "abi", "linux"))
	if err != nil {
		return err
	}
	regs = bytes.Replace(regs, []byte("\npackage main\n"), []byte("\npackage arch\n"), 1)
	if err := os.WriteFile(filepath.Join(archDir, "ptraceregs_xarm.go"), regs, 0o644); err != nil {
		return err
	}

	// The helpers, cut out of subprocess_arm64.go.
	pdir := filepath.Join(refs, "pkg", "sentry", "platform", "ptrace")
	path := filepath.Join(pdir, "subprocess_arm64.go")
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, b, parser.ParseComments)
	if err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString("package main\n\n")
	sb.WriteString("import (\n\t\"fmt\"\n\t\"strings\"\n\n\t\"z.gfire.dev/gvx/internal/xsys/unix\"\n\t\"z.gfire.dev/gvx/pkg/abi/linux\"\n\t\"" + ptraceShadowModule + "/arch\"\n)\n\n")
	sb.WriteString("var _ = fmt.Sprint\nvar _ = strings.Builder{}\nvar _ = linux.SIGSYS\n\n")
	found := 0
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Recv != nil || !ptraceArm64Funcs[d.Name.Name] {
				continue
			}
			found++
			sb.Write(b[fset.Position(d.Pos()).Offset:fset.Position(d.End()).Offset])
			sb.WriteString("\n\n")
		case *ast.GenDecl:
			if d.Tok == token.CONST {
				sb.Write(b[fset.Position(d.Pos()).Offset:fset.Position(d.End()).Offset])
				sb.WriteString("\n\n")
			}
		}
	}
	if found != len(ptraceArm64Funcs) {
		return fmt.Errorf("%s: found %d of %d helpers", path, found, len(ptraceArm64Funcs))
	}
	// The restart errnos.
	lpath := filepath.Join(pdir, "subprocess.go")
	lb, err := os.ReadFile(lpath)
	if err != nil {
		return err
	}
	lf, err := parser.ParseFile(fset, lpath, lb, 0)
	if err != nil {
		return err
	}
	for _, d := range lf.Decls {
		if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.CONST && strings.HasPrefix(g.Specs[0].(*ast.ValueSpec).Names[0].Name, "ERESTART") {
			sb.Write(lb[fset.Position(g.Pos()).Offset:fset.Position(g.End()).Offset])
			sb.WriteString("\n\n")
		}
	}
	out, err := imports.Process("helpers_xarm.go", []byte(sb.String()), nil)
	if err != nil {
		return fmt.Errorf("arm64 helpers: %w", err)
	}
	mainDir := filepath.Join(tmp, "arm64main")
	if err := os.Mkdir(mainDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(mainDir, "helpers_xarm.go"), out, 0o644); err != nil {
		return err
	}
	return ptraceCopyEmitter(oracleDir, "emit_arm64.go", filepath.Join(mainDir, "zz_emit_xarm.go"))
}

// ptraceRewriteImports replaces an import path in every file of dir.
func ptraceRewriteImports(dir, from, to string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			if err := ptraceRewriteImports(filepath.Join(dir, e.Name()), from, to); err != nil {
				return err
			}
			continue
		}
		p := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.WriteFile(p, bytes.ReplaceAll(b, []byte(from), []byte(to)), 0o644); err != nil {
			return err
		}
	}
	return nil
}
