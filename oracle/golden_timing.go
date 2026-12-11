package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("timing", goldenTiming) }

// goldenTiming runs TestGoldenTiming (timing_golden_test.go), which writes
// timing.txt, export.json, and starttime.txt. TZ=UTC makes time.Local UTC,
// so formatted times do not depend on the host.
func goldenTiming(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenTiming$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_TIMING="+abs, "TZ=UTC")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
