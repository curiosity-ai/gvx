package main

import (
	"bytes"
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
)

// archShadowArch lists the files of .references/pkg/sentry/arch that the
// arm64 shadow build compiles as package main.
var archShadowArch = []string{
	"arch.go", "aligned.go", "auxv.go", "stack.go", "stack_unsafe.go",
	"arch_aarch64.go", "arch_arm64.go", "signal_arm64.go", "signal_arm64_fpsimd_xplat.go",
	"syscalls_arm64.go", "fpsimd_layout_xplat.go",
	"arch_arm64_abi_autogen_unsafe.go", "arch_aarch64_abi_autogen_unsafe.go",
	"arch_abi_autogen_unsafe.go", "arch_unsafe_abi_autogen_unsafe.go",
}

// archShadowFpu lists the files of .references/pkg/sentry/arch/fpu that the
// shadow build compiles as its own fpu package.
var archShadowFpu = []string{
	"fpu.go", "fpu_unsafe.go", "fpu_arm64.go", "fpu_arm64_abi_autogen_unsafe.go",
	"fpu_abi_autogen_unsafe.go", "fpu_unsafe_abi_autogen_unsafe.go",
}

// archShadowModule is the module path of the shadow build. It sits under
// z.gfire.dev/gvx so the copies may import the internal packages of the tree.
const archShadowModule = "z.gfire.dev/gvx/archshadow"

// archShadowRewrites are exact edits; each must apply exactly once.
var archShadowRewrites = map[string][][2]string{
	// The registers protobuf is not part of the port.
	"arch_aarch64.go": {
		{"\trpb \"z.gfire.dev/gvx/pkg/sentry/arch/registers_go_proto\"\n", ""},
	},
}

// goldenArchArm64 writes structs_arm64.txt and arm64.txt. pkg/sentry/arch
// builds for one architecture at a time, so the step copies the arm64
// sources, with the arm64 fpu package and the arm64 linux.PtraceRegs, into a
// temporary module on the linux/amd64 oracle host and runs
// oracle/archshadow/emit_arm64.go there. The copies drop their build
// constraints and are otherwise unchanged except for archShadowRewrites, the
// fpu import path, and the linux. prefix of the arm64-only PtraceRegs and
// PSR_* names.
func goldenArchArm64(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	src := filepath.Join(refs, "pkg", "sentry", "arch")
	tmp, err := os.MkdirTemp(oracleDir, "archshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module "+archShadowModule+"\n", 1)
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

	if err := os.Mkdir(filepath.Join(tmp, "fpu"), 0o755); err != nil {
		return err
	}
	for _, name := range archShadowFpu {
		if err := archShadowCopy(filepath.Join(src, "fpu", name), filepath.Join(tmp, "fpu", archSuffix.Replace(name)), "fpu", "fpu"); err != nil {
			return err
		}
	}
	for _, name := range archShadowArch {
		if err := archShadowCopy(filepath.Join(src, name), filepath.Join(tmp, archSuffix.Replace(name)), "arch", "main"); err != nil {
			return err
		}
	}
	regs, err := archShadowPtraceRegs(filepath.Join(refs, "pkg", "abi", "linux"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "ptraceregs_xarm.go"), regs, 0o644); err != nil {
		return err
	}
	emit, err := os.ReadFile(filepath.Join(oracleDir, "archshadow", "emit_arm64.go"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "emit_xarm.go"), []byte(buildLine.ReplaceAllString(string(emit), "")), 0o644); err != nil {
		return err
	}

	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "run", ".", abs)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("arm64 shadow: %v: %s", err, stderr.String())
	}
	return nil
}

// archShadowCopy copies one source file, dropping build constraints,
// renaming the package, and applying the shadow rewrites.
func archShadowCopy(from, to, pkg, newPkg string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	s := buildLine.ReplaceAllString(string(b), "")
	clause := "\npackage " + pkg + "\n"
	if !strings.Contains(s, clause) {
		return fmt.Errorf("%s: no package clause", from)
	}
	s = strings.Replace(s, clause, "\npackage "+newPkg+"\n", 1)
	for _, rw := range archShadowRewrites[filepath.Base(from)] {
		if strings.Count(s, rw[0]) != 1 {
			return fmt.Errorf("%s: rewrite %q does not apply once", from, rw[0])
		}
		s = strings.Replace(s, rw[0], rw[1], 1)
	}
	if filepath.Base(from) == "arch_aarch64.go" {
		// Drop the Proto method, the only user of the protobuf import.
		i := strings.Index(s, "// Proto returns")
		j := strings.Index(s[i:], "\n}\n")
		if i < 0 || j < 0 {
			return fmt.Errorf("%s: no Proto method", from)
		}
		s = s[:i] + s[i+j+3:]
	}
	s = strings.ReplaceAll(s, `"z.gfire.dev/gvx/pkg/sentry/arch/fpu"`, `"`+archShadowModule+`/fpu"`)
	s = strings.ReplaceAll(s, "linux.PtraceRegs", "PtraceRegs")
	s = strings.ReplaceAll(s, "linux.PSR_", "PSR_")
	out, err := imports.Process(to, []byte(s), nil)
	if err != nil {
		return fmt.Errorf("%s: %w", from, err)
	}
	return os.WriteFile(to, out, 0o644)
}

// archShadowPtraceRegs returns the arm64 linux.PtraceRegs as a file of the
// main package: ptrace_arm64.go plus the PtraceRegs methods that go_marshal
// generated in linux_arm64_abi_autogen_unsafe.go.
func archShadowPtraceRegs(linuxDir string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(linuxDir, "ptrace_arm64.go"))
	if err != nil {
		return nil, err
	}
	s := buildLine.ReplaceAllString(string(b), "")
	s = strings.Replace(s, "\npackage linux\n", "\npackage main\n", 1)

	gen := filepath.Join(linuxDir, "linux_arm64_abi_autogen_unsafe.go")
	g, err := os.ReadFile(gen)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, gen, g, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	var sb strings.Builder
	sb.WriteString(s)
	sb.WriteString("\n")
	for _, imp := range f.Imports {
		fmt.Fprintf(&sb, "import %s\n", imp.Path.Value)
	}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Recv == nil {
			continue
		}
		t := fd.Recv.List[0].Type
		if st, ok := t.(*ast.StarExpr); ok {
			t = st.X
		}
		if id, ok := t.(*ast.Ident); !ok || id.Name != "PtraceRegs" {
			continue
		}
		sb.Write(g[fset.Position(fd.Pos()).Offset:fset.Position(fd.End()).Offset])
		sb.WriteString("\n\n")
	}
	// The appended import lines follow declarations, so move them up.
	src := sb.String()
	var importLines, rest []string
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(line, "import \"") {
			importLines = append(importLines, line)
		} else {
			rest = append(rest, line)
		}
	}
	joined := strings.Join(rest, "\n")
	joined = strings.Replace(joined, "\npackage main\n", "\npackage main\n\n"+strings.Join(importLines, "\n")+"\n", 1)
	return imports.Process("ptraceregs_xarm.go", []byte(joined), nil)
}
