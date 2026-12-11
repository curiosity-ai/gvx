package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("seccheckpoints", goldenSeccheckPoints) }

// goldenSeccheckPoints writes points.txt: real syscalls with seccheck
// points enabled (syscallsgolden/seccheck_points_golden_test.go). It runs in
// syscallsgolden's test binary, which imports the real syscall tables.
func goldenSeccheckPoints(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenSeccheckPoints$", "./syscallsgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_SECCHECKPOINTS="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
