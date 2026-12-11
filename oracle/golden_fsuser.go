package main

// Golden data for pkg/sentry/fsimpl/user. The scripts run in
// fsuser_golden_test.go, in a fresh go test process, so the oracle binary
// does not link the kernel package.

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("fsuser", goldenFsUser) }

func goldenFsUser(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenFsUser$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_FSUSER="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
