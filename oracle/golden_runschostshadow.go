package main

// runschostShadow runs the unexported logic of a runsc host package. It copies
// the package's non-test sources, with their build constraints, into a
// temporary nested module under z.gfire.dev/gvx (so the copies may import the
// tree's internal packages), renames the package to main, applies exact
// source edits, adds the emitter files of an oracle directory, and runs the
// result with the output path as its argument.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type runschostShadowSpec struct {
	src     string                 // package directory under .references
	pkg     string                 // the package name in those files
	emitDir string                 // emitter directory under oracle/
	rewrite map[string][][2]string // exact edits per file; each applies once
	env     []string               // extra environment of the build and run
}

func runschostShadow(sh runschostShadowSpec, out string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	tmp, err := os.MkdirTemp(oracleDir, "runschostshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module z.gfire.dev/gvx/runschostshadow\n", 1)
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
	srcDir := filepath.Join(refs, sh.src)
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	applied := map[string]int{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			return err
		}
		s := string(b)
		clause := "\npackage " + sh.pkg + "\n"
		if !strings.Contains(s, clause) {
			return fmt.Errorf("%s: no package clause", name)
		}
		s = strings.Replace(s, clause, "\npackage main\n", 1)
		for _, r := range sh.rewrite[name] {
			if strings.Count(s, r[0]) != 1 {
				return fmt.Errorf("%s: rewrite %q does not apply exactly once", name, r[0])
			}
			s = strings.Replace(s, r[0], r[1], 1)
			applied[name]++
		}
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(s), 0o644); err != nil {
			return err
		}
	}
	for name, rs := range sh.rewrite {
		if applied[name] != len(rs) {
			return fmt.Errorf("%s: rewrites of a missing file", name)
		}
	}
	emits, err := os.ReadDir(filepath.Join(oracleDir, sh.emitDir))
	if err != nil {
		return err
	}
	for _, e := range emits {
		b, err := os.ReadFile(filepath.Join(oracleDir, sh.emitDir, e.Name()))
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
	cmd.Env = append(append(os.Environ(), "GOFLAGS=-mod=mod"), sh.env...)
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("%s shadow: %v: %s", sh.src, err, stderr.String())
	}
	return nil
}
