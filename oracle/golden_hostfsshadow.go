package main

// Golden data for the unexported parts of pkg/sentry/fsimpl/hostfs: the
// .gvx_meta codec, the journal flush and compaction, and the orphan
// collector. The step copies the hostfs sources that build for the oracle
// host into a temporary module under z.gfire.dev/gvx (they import internal
// packages of the tree) and runs the emitters of oracle/hostfsshadow there.
// The copies keep their build constraints and code; only the package clause
// changes. hostfsShadowExtra adds pure-logic files of other hosts, renamed so
// that their file name carries no build constraint.

import (
	"bytes"
	"fmt"
	"go/build"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("hostfsshadow", goldenHostfsShadow) }

const hostfsShadowModule = "z.gfire.dev/gvx/hostfsshadow"

// hostfsShadowExtra maps files of other hosts to the name of their copy. Each
// copy drops its build constraint. The files must only declare names that the
// host build lacks.
var hostfsShadowExtra = map[string]string{}

// hostfsShadowTests maps test files whose fixtures the emitters use to the
// declarations that the copy drops: the helpers that need package testing.
var hostfsShadowTests = map[string][]string{
	"volume_test.go": {"openEnvAt", "resolvedTempDir", "hostNames"},
}

// hostfsShadowRun builds the shadow package with the emitters of emitDir and
// runs it with out as its argument.
func hostfsShadowRun(emitDir, out string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	src := filepath.Join(refs, "pkg", "sentry", "fsimpl", "hostfs")
	tmp, err := os.MkdirTemp(oracleDir, "hostfsshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module "+hostfsShadowModule+"\n", 1)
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
	ctx := build.Default
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if ok, err := ctx.MatchFile(src, name); err != nil || !ok {
			continue
		}
		if err := hostfsShadowCopy(filepath.Join(src, name), filepath.Join(tmp, name), false); err != nil {
			return err
		}
	}
	for from, to := range hostfsShadowExtra {
		if err := hostfsShadowCopy(filepath.Join(src, from), filepath.Join(tmp, to), true); err != nil {
			return err
		}
	}
	for from, drop := range hostfsShadowTests {
		b, err := os.ReadFile(filepath.Join(src, from))
		if err != nil {
			return err
		}
		dropSet := make(map[string]bool, len(drop))
		for _, d := range drop {
			dropSet[d] = true
		}
		dropped := map[string]bool{}
		out, err := osShadowRewrite(from, string(b), "hostfs", dropSet, dropped)
		if err != nil {
			return fmt.Errorf("hostfs shadow: %s: %v", from, err)
		}
		if len(dropped) != len(drop) {
			return fmt.Errorf("hostfs shadow: %s: dropped %d of %d declarations", from, len(dropped), len(drop))
		}
		name := "zz_fixture_" + strings.TrimSuffix(from, "_test.go") + ".go"
		if err := os.WriteFile(filepath.Join(tmp, name), out, 0o644); err != nil {
			return err
		}
	}
	if err := hostfsWindowsShadow(src, tmp, hostfsShadowModule); err != nil {
		return err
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
		s := buildLine.ReplaceAllString(string(b), "")
		if err := os.WriteFile(filepath.Join(tmp, "zz_"+e.Name()), []byte(s), 0o644); err != nil {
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
		return fmt.Errorf("hostfs shadow: %v: %s", err, stderr.String())
	}
	return nil
}

// hostfsShadowCopy copies one source file as package main. strip drops its
// build constraint.
func hostfsShadowCopy(from, to string, strip bool) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	s := "\n" + string(b)
	if strip {
		s = buildLine.ReplaceAllString(s, "")
	}
	if !strings.Contains(s, "\npackage hostfs\n") {
		return fmt.Errorf("%s: no package clause", from)
	}
	s = strings.Replace(s, "\npackage hostfs\n", "\npackage main\n", 1)
	return os.WriteFile(to, []byte(s[1:]), 0o644)
}

func goldenHostfsShadow(dir string) error {
	return hostfsShadowRun("hostfsshadow", dir)
}
