package main

// Golden data for runsc/cgroup. The emitter runs inside a copy of the
// package (oracle/cgroupshadow) so it reaches the unexported helpers and
// points the cgroup root at a fixture tree in a temporary directory. The
// package imports internal/xsys/unix, so the copy is a temporary module
// nested under z.gfire.dev/gvx, as in golden_archarm.go.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("cgroup", goldenCgroup) }

func goldenCgroup(dir string) error {
	return runInternalShadow("runsc/cgroup", "cgroup", "cgroupshadow", "z.gfire.dev/gvx/cgroupshadow", filepath.Join(dir, "cgroup.txt"))
}

// runInternalShadow is runPackageShadow for packages that import the tree's
// internal packages: the copy is its own module under z.gfire.dev/gvx.
func runInternalShadow(src, pkg, emitDir, module, out string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	tmp, err := os.MkdirTemp(oracleDir, "ishadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module "+module+"\n", 1)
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
	srcDir := filepath.Join(refs, src)
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			return err
		}
		s := "\n" + buildLine.ReplaceAllString(string(b), "")
		clause := "\npackage " + pkg + "\n"
		if !strings.Contains(s, clause) {
			return fmt.Errorf("%s: no package clause", name)
		}
		s = strings.Replace(s, clause, "\npackage main\n", 1)
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(s), 0o644); err != nil {
			return err
		}
	}
	emits, err := os.ReadDir(filepath.Join(oracleDir, emitDir))
	if err != nil {
		return err
	}
	for _, e := range emits {
		b, err := os.ReadFile(filepath.Join(oracleDir, emitDir, e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, "zz_"+e.Name()), []byte(buildLine.ReplaceAllString(string(b), "")), 0o644); err != nil {
			return err
		}
	}
	abs, err := filepath.Abs(out)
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
		return fmt.Errorf("%s shadow: %v: %s", pkg, err, stderr.String())
	}
	return nil
}
