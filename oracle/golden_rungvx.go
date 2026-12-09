package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("rungvx", goldenRungvx) }

// goldenRungvx runs rungvxgolden's tests, whose binary imports pkg/rungvx
// and with it pkg/gvx, which sets up syscall tables and runtime state in init.
func goldenRungvx(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenRungvx", "./rungvxgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_RUNGVX="+abs, "CGO_ENABLED=0", "TZ=UTC")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
