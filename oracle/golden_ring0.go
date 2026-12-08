package main

// Golden data for pkg/ring0. Two shadow builds copy the portable sources of
// each architecture into a temporary main package with an emitter from
// oracle/ring0shadow. Functions without a body (assembly stubs) get one: the
// addrOf helpers return 0, xgetbv returns ring0ShadowXCR0, and the rest
// panic. The arm64 build compiles on the oracle host, so it leaves out the
// files that touch arm64 registers and extracts IsCanonical alone.

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

func init() { registerGolden("ring0", goldenRing0) }

var ring0ShadowFiles = map[string][]string{
	"amd64": {
		"ring0.go", "defs.go", "defs_amd64.go", "x86.go", "lib_amd64.go", "kernel.go",
		"kernel_amd64.go", "kernel_unsafe.go", "entry_amd64.go", "bluepill_windows.go",
	},
	"arm64": {"ring0.go", "defs.go", "aarch64.go", "defs_arm64.go", "kernel_unsafe.go"},
}

func goldenRing0(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	src := filepath.Join(oracleDir, "..", ".references", "pkg", "ring0")
	for _, arch := range []string{"amd64", "arm64"} {
		if err := ring0Shadow(oracleDir, src, arch, filepath.Join(dir, arch+".txt")); err != nil {
			return fmt.Errorf("ring0 %s: %w", arch, err)
		}
	}
	return nil
}

// ring0StubBodies gives every body-less function a body.
func ring0StubBodies(name, s string) (string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, s, parser.ParseComments)
	if err != nil {
		return "", err
	}
	type ins struct {
		off  int
		text string
	}
	var edits []ins
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body != nil {
			continue
		}
		body := ` { panic("shadow") }`
		switch n := fd.Name.Name; {
		case strings.HasPrefix(n, "addrOf") || strings.HasPrefix(n, "AddrOf"):
			body = " { return 0 }"
		case n == "xgetbv":
			body = " { return ring0ShadowXCR0 }"
		}
		edits = append(edits, ins{fset.Position(fd.End()).Offset, body})
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].off > edits[j].off })
	for _, e := range edits {
		s = s[:e.off] + e.text + s[e.off:]
	}
	return s, nil
}

var ring0IsCanonical = regexp.MustCompile(`(?s)func IsCanonical\(addr uint64\) bool \{.*?\n\}\n`)

func ring0Shadow(oracleDir, src, arch, out string) error {
	tmp, err := os.MkdirTemp(oracleDir, "ring0shadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	write := func(name, s string) error {
		return os.WriteFile(filepath.Join(tmp, strings.Replace(archSuffix.Replace(name), "_windows", "_xwin", 1)), []byte(s), 0o644)
	}
	toMain := func(name, s string) (string, error) {
		s = buildLine.ReplaceAllString(s, "")
		if !strings.Contains(s, "\npackage ring0\n") {
			return "", fmt.Errorf("%s: no package clause", name)
		}
		return strings.Replace(s, "\npackage ring0\n", "\npackage main\n", 1), nil
	}
	for _, name := range ring0ShadowFiles[arch] {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		s, err := toMain(name, string(b))
		if err != nil {
			return err
		}
		if s, err = ring0StubBodies(name, s); err != nil {
			return err
		}
		if err := write(name, s); err != nil {
			return err
		}
	}
	if arch == "arm64" {
		b, err := os.ReadFile(filepath.Join(src, "kernel_arm64.go"))
		if err != nil {
			return err
		}
		fn := ring0IsCanonical.Find(b)
		if fn == nil {
			return fmt.Errorf("kernel_arm64.go: no IsCanonical")
		}
		if err := write("iscanonical.go", "package main\n\n"+string(fn)); err != nil {
			return err
		}
	}
	b, err := os.ReadFile(filepath.Join(oracleDir, "ring0shadow", "emit_"+arch+".go"))
	if err != nil {
		return err
	}
	if err := write("emit_"+arch+".go", buildLine.ReplaceAllString(string(b), "")); err != nil {
		return err
	}
	cmd := exec.Command("go", "run", "./"+filepath.Base(tmp), out)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Dir = oracleDir
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("%v: %s", err, stderr.String())
	}
	return nil
}
