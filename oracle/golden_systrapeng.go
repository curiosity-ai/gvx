package main

// Golden data for the Linux engine of pkg/sentry/platform/systrap.
//
// The engine imports internal packages and keeps its state unexported, so
// this step builds a temporary nested module under z.gfire.dev/gvx:
//
//   - stubs.txt holds the machine code of initStubProcess (stub_amd64.s),
//     read from the symbol table of a binary that links the real package.
//   - e2e.txt runs real guest code through a copy of the engine, renamed to
//     package main, with oracle/systrapengshadow/emit_e2e.go.
//   - e2e_subblocks.txt runs the same guest code with the sub-block layer
//     forced on (GVX_SYSTRAP_SUBBLOCKS=1).
//   - filters.txt holds the platform syscall filters.

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("systrapeng", goldenSystrapEng) }

// systrapEngModule is the module path of the shadow build.
const systrapEngModule = "z.gfire.dev/gvx/systrapengshadow"

func goldenSystrapEng(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	tmp, err := os.MkdirTemp(oracleDir, "systrapeng_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := systrapEngModuleFiles(oracleDir, refs, tmp); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := systrapEngStubs(tmp, filepath.Join(abs, "stubs.txt")); err != nil {
		return err
	}
	if err := systrapEngCopyPackage(oracleDir, refs, tmp); err != nil {
		return err
	}
	if err := systrapEngRun(tmp, nil, "./engmain", abs); err != nil {
		return err
	}
	// The same scenario through the sub-block layer, which a 4 KB host runs
	// only when forced.
	return systrapEngRun(tmp, []string{"GVX_SYSTRAP_SUBBLOCKS=1"}, "./engmain", abs)
}

// systrapEngModuleFiles writes go.mod and go.sum of the nested module.
func systrapEngModuleFiles(oracleDir, refs, tmp string) error {
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module "+systrapEngModule+"\n", 1)
	m = strings.Replace(m, "=> ../.references", "=> "+refs, 1)
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(m), 0o644); err != nil {
		return err
	}
	sum, err := os.ReadFile(filepath.Join(oracleDir, "go.sum"))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(tmp, "go.sum"), sum, 0o644)
}

// systrapEngCopyPackage copies the systrap package, with its build
// constraints and assembly, as package main, and adds the emitter.
func systrapEngCopyPackage(oracleDir, refs, tmp string) error {
	src := filepath.Join(refs, "pkg", "sentry", "platform", "systrap")
	dst := filepath.Join(tmp, "engmain")
	if err := os.Mkdir(dst, 0o755); err != nil {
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
			clause := "\npackage systrap\n"
			if !strings.Contains(s, clause) {
				return fmt.Errorf("%s: no package clause", name)
			}
			s = strings.Replace(s, clause, "\npackage main\n", 1)
		}
		if err := os.WriteFile(filepath.Join(dst, name), []byte(s), 0o644); err != nil {
			return err
		}
	}
	b, err := os.ReadFile(filepath.Join(oracleDir, "systrapengshadow", "emit_e2e.go"))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dst, "zz_emit_e2e.go"), []byte(buildLine.ReplaceAllString(string(b), "")), 0o644)
}

// systrapEngRun runs a package of the nested module with go run.
func systrapEngRun(tmp string, env []string, pkg string, args ...string) error {
	cmd := exec.Command("go", append([]string{"run", pkg}, args...)...)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Dir = tmp
	cmd.Env = append(append(os.Environ(), "GOFLAGS=-mod=mod"), env...)
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("systrapeng: %v: %s", err, stderr.String())
	}
	return nil
}

// systrapEngStubs builds a linux/amd64 program that links the real systrap
// package and writes the bytes of its stub symbol.
func systrapEngStubs(tmp, out string) error {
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
	bin := filepath.Join(tmp, "stubprog_amd64")
	cmd := exec.Command("go", "build", "-o", bin, "./stubprog")
	cmd.WaitDelay = time.Minute
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("build stub program: %v: %s", err, stderr.String())
	}
	code, err := ptraceSymbolBytes(bin, "z.gfire.dev/gvx/pkg/sentry/platform/systrap.initStubProcess")
	if err != nil {
		return err
	}
	return createText(out, func(w *bufio.Writer) {
		fmt.Fprintf(w, "stub amd64 initStubProcess %d %x\n", len(code), code)
	})
}
