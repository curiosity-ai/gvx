package main

// runPackageShadow runs emitter files inside a copy of a Go package, for
// packages the oracle cannot import (internal packages) or whose helpers are
// unexported. It copies the non-test sources of src, renamed to package main,
// together with the emitter files of emitDir into a temporary directory of
// the oracle module, and runs it with the output path as its argument. The
// copies keep their code unchanged.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func runPackageShadow(src, pkg, emitDir, out string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(oracleDir, "shadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	srcDir := filepath.Join(oracleDir, "..", ".references", src)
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
		s := buildLine.ReplaceAllString(string(b), "")
		if err := os.WriteFile(filepath.Join(tmp, "zz_"+e.Name()), []byte(s), 0o644); err != nil {
			return err
		}
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "run", "./"+filepath.Base(tmp), abs)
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

// runNested runs a nested go command. WaitDelay bounds the wait for output
// pipes that a detached grandchild of the go tool (such as its telemetry
// child) may hold open. If the command itself exited cleanly, that expiry is
// not a failure: its output was already copied.
func runNested(cmd *exec.Cmd) error {
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		return nil
	}
	return err
}
