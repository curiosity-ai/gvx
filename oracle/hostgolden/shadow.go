package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var buildLine = regexp.MustCompile(`(?m)^(//go:build|// \+build) .*\n`)

// oracleDir returns the oracle module directory: the working directory,
// which must sit next to .references.
func oracleDir() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(wd, "..", ".references", "go.mod")); err != nil {
		return "", fmt.Errorf("run hostgolden from oracle/: %w", err)
	}
	return wd, nil
}

// runHostShadow copies files of a Go tree package (renamed to package main)
// and emitter files of an oracle directory into a temporary main package of
// the oracle module, and runs it on this host with out as its argument. Unlike
// the oracle's Linux shadows, the copies keep their build constraints, so the
// host's own variants build.
func runHostShadow(src, pkg string, files []string, emitDir, out string) error {
	od, err := oracleDir()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(od, "hostshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, name := range files {
		b, err := os.ReadFile(filepath.Join(od, "..", ".references", src, name))
		if err != nil {
			return err
		}
		s := "\n" + string(b)
		clause := "\npackage " + pkg + "\n"
		if !strings.Contains(s, clause) {
			return fmt.Errorf("%s: no package clause", name)
		}
		s = strings.Replace(s, clause, "\npackage main\n", 1)
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(s[1:]), 0o644); err != nil {
			return err
		}
	}
	emits, err := os.ReadDir(filepath.Join(od, emitDir))
	if err != nil {
		return err
	}
	for _, e := range emits {
		b, err := os.ReadFile(filepath.Join(od, emitDir, e.Name()))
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
	cmd.Dir = od
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil && !(errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState.Success()) {
		return fmt.Errorf("%v: %s", err, stderr.String())
	}
	return nil
}

// copyFileTo appends the bytes of path to w.
func copyFileTo(w interface{ Write([]byte) (int, error) }, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
